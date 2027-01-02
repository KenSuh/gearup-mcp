use crate::{
    Error, GatewayError, Result,
    credentials::{Credentials, Stored},
    oauth,
    session::{Role, Scope, Session},
    whoami::WhoAmI,
};
use reqwest::{
    Client, ClientBuilder, RequestBuilder, Response, StatusCode, Url,
    dns::{Addrs, Name, Resolve, Resolving},
};
use serde_json::{Value, json};
use std::{
    env,
    fmt::{self, Display, Formatter},
    io,
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
    time::Duration,
};

pub const MANIFEST_LIMIT: usize = 8 * 1024 * 1024;
const MAX_TOOL_RESPONSE_BYTES: usize = 68 * 1024 * 1024;
const ERROR_LIMIT: usize = 1024 * 1024;
const WHOAMI_LIMIT: usize = 1024 * 1024;
const TRANSFER_LIMIT: usize = 96 * 1024 * 1024;
const MAX_RELEASE_REDIRECTS: usize = 5;

fn ip_literal(url: &Url) -> Option<IpAddr> {
    url.host_str()?.trim_matches(['[', ']']).parse().ok()
}

fn is_loopback(url: &Url) -> bool {
    url.host_str() == Some("localhost") || ip_literal(url).is_some_and(|ip| ip.is_loopback())
}

/// Whether the address is on the public internet. `IpAddr::is_global` is not stable yet.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_documentation()
                // This network, and the reserved range that ends with the broadcast address.
                || a == 0
                || a >= 240
                // Carrier-grade NAT, benchmarks, protocol assignments and the old 6to4 relays.
                || (a == 100 && b & 0xc0 == 64)
                || (a == 198 && b & 0xfe == 18)
                || [a, b, c] == [192, 0, 0]
                || [a, b, c] == [192, 88, 99])
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Public addresses are all in 2000::/3. Loopback, NAT64, unique local, link-local and
            // multicast addresses are not. Within it, Teredo and 6to4 carry an IPv4 address.
            a & 0xe000 == 0x2000
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

/// Whether the host is this computer or an address that is not public. Names are not resolved here.
/// `PublicOnly` checks what they resolve to.
fn is_internal(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    host == "localhost"
        || host.ends_with(".localhost")
        || ip_literal(url).is_some_and(|ip| !is_public(ip))
}

#[derive(Debug)]
struct InternalAddress;

impl Display for InternalAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("the name resolves to an address that is not public")
    }
}

impl std::error::Error for InternalAddress {}

/// The resolver of the operating system.
struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(Box::new(found.collect::<Vec<_>>().into_iter()) as Addrs)
        })
    }
}

/// Refuses a name if any of its addresses is not public. reqwest connects to the very addresses
/// that were checked, so a different answer to a later lookup changes nothing.
struct PublicOnly<R>(R);

impl<R: Resolve> Resolve for PublicOnly<R> {
    fn resolve(&self, name: Name) -> Resolving {
        let resolving = self.0.resolve(name);
        Box::pin(async move {
            let found: Vec<SocketAddr> = resolving.await?.collect();
            if !found.iter().all(|address| is_public(address.ip())) {
                return Err(InternalAddress.into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

pub(crate) fn url(value: &str) -> Result<Url> {
    let u = Url::parse(value).map_err(|_| "INVALID_URL")?;
    u.host_str().ok_or("INVALID_URL")?;
    if !(u.scheme() == "https" || (u.scheme() == "http" && is_loopback(&u)))
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err("UNSAFE_URL".into());
    }
    Ok(u)
}

pub fn server_url(server: &str) -> Result<String> {
    let u = url(server)?;
    if u.query().is_some() {
        return Err("INVALID_SERVER".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_owned())
}

/// The scheme, host and port that a token is bound to.
pub(crate) fn origin_of(value: &str) -> Result<String> {
    Ok(url(value)?.origin().ascii_serialization())
}

/// The settings that all clients share. Each redirect is left to the caller.
fn direct() -> ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
}

/// A client that connects to public addresses only. hyper does not resolve IP addresses in a URL, so
/// those need `is_internal` first. A proxy would resolve the name itself, so none is used.
fn public_only(resolver: impl Resolve + 'static) -> ClientBuilder {
    direct().no_proxy().dns_resolver(PublicOnly(resolver))
}

/// The client of this process for everything but storage hosts, which have their own. It holds
/// no token or cookie. Each request brings those itself.
pub(crate) fn client() -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = direct()
        // Node closes an idle connection after 5 seconds. A POST sent at that moment would fail.
        .pool_idle_timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| "CLIENT_INIT_FAILED")?;
    Ok(CLIENT.get_or_init(|| client))
}

pub(crate) fn configured_origin() -> Result<Option<String>> {
    match env::var("GEARUP_TOKEN_ORIGIN") {
        Ok(value) => {
            let parsed = url(&value)?;
            if parsed.path() != "/" || parsed.query().is_some() {
                return Err("INVALID_TOKEN_ORIGIN".into());
            }
            Ok(Some(parsed.origin().ascii_serialization()))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("INVALID_TOKEN_ORIGIN".into()),
    }
}

/// GEARUP_TOKEN and the origin it is pinned to.
pub(crate) fn pinned_token(server: &str, saved: Option<&str>) -> Result<Option<(String, String)>> {
    let token = match env::var("GEARUP_TOKEN") {
        Err(env::VarError::NotPresent) => return Ok(None),
        Ok(token) if !token.trim().is_empty() => token,
        _ => return Err("INVALID_TOKEN".into()),
    };
    let configured = configured_origin()?;
    let pin = configured
        .as_deref()
        .or(saved)
        .ok_or("TOKEN_ORIGIN_REQUIRED")?;
    if pin != origin_of(server)? {
        return Err("TOKEN_ORIGIN_MISMATCH".into());
    }
    Ok(Some((token, pin.to_owned())))
}

/// What a request may prove to the gateway. Each token is already checked against its origin.
enum Auth {
    Anonymous,
    /// GEARUP_TOKEN. It comes before a stored login.
    Pinned {
        token: String,
        origin: String,
    },
    /// A login stored by `gearup login`, which can be renewed.
    Login(Box<Credentials>),
}

/// A server, and the one sign-in that every request of an operation uses there. Only
/// `Snapshot::gateway` makes one. Nothing here reads a login from the disk, so a sign-in of another
/// account cannot change who the later requests are from.
pub(crate) struct Gateway {
    server: String,
    auth: Auth,
}

impl Gateway {
    pub(crate) fn new(server: &str, token_origin: Option<&str>, login: &Stored) -> Result<Self> {
        let server = server_url(server)?;
        let auth = match pinned_token(&server, token_origin)? {
            Some((token, origin)) => Auth::Pinned { token, origin },
            None => {
                // A login for any other origin does not exist here.
                let origin = origin_of(&server)?;
                match login.clone()?.filter(|login| login.origin == origin) {
                    Some(login) => Auth::Login(Box::new(login)),
                    None => Auth::Anonymous,
                }
            }
        };
        Ok(Self { server, auth })
    }

    /// The address of the server without a slash at its end.
    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    /// The origin a session keeps for GEARUP_TOKEN. A stored login has its own and never sets it.
    pub(crate) fn pin(&self) -> Option<String> {
        match &self.auth {
            Auth::Pinned { origin, .. } => Some(origin.clone()),
            Auth::Anonymous | Auth::Login(_) => None,
        }
    }

    /// Whether there is a token for this server, from the environment or from a login.
    pub(crate) fn is_authenticated(&self) -> bool {
        !matches!(self.auth, Auth::Anonymous)
    }

    /// Keeps the access token as it is, so a request never writes a renewed login to the disk.
    pub(crate) fn without_renewal(self) -> Self {
        let auth = match self.auth {
            Auth::Login(login) => Auth::Pinned {
                token: login.access_token,
                origin: login.origin,
            },
            other => other,
        };
        Self { auth, ..self }
    }

    /// Builds a request. The token is added when it is sent.
    fn request(&self, path: &str, post: bool) -> Result<RequestBuilder> {
        let endpoint = format!("{}{path}", self.server);
        Ok(if post {
            client()?.post(endpoint)
        } else {
            client()?.get(endpoint)
        })
    }

    fn role_request(
        &self,
        role: Role,
        scope: &Scope,
        suffix: &str,
        post: bool,
    ) -> Result<RequestBuilder> {
        let path = format!("/mcp/{}{suffix}", role.name());
        scoped(self.request(&path, post)?, role, scope)
    }
}

/// Adds the selected company, supplier, lane or workspace to a request.
fn scoped(mut req: RequestBuilder, role: Role, scope: &Scope) -> Result<RequestBuilder> {
    if let Some(cookie) = scope.cookie(role)? {
        // The gateway reads the scope header first and falls back to the cookie.
        let header = match role {
            Role::Demand => Some("x-gearup-active-tenant"),
            Role::Supplier => Some("x-gearup-active-supplier"),
            Role::Supporter => Some("x-gearup-supporter-lane"),
            Role::Admin => None,
        };
        if let (Some(header), Some((_, id))) = (header, cookie.split_once('=')) {
            req = req.header(header, id);
        }
        req = req.header("cookie", cookie);
    }
    if let Some(id) = &scope.delegated_workspace {
        req = req.header("x-delegated-workspace-id", id);
    }
    Ok(req)
}

/// The error in a JSON-RPC answer. `http_status` is what the answer came with, if that matters.
pub(crate) fn rpc_error(rpc: &mut Value, http_status: Option<u16>) -> Option<Error> {
    gateway_error(rpc, http_status).map(Error::Gateway)
}

fn gateway_error(rpc: &mut Value, http_status: Option<u16>) -> Option<Box<GatewayError>> {
    let error = rpc.get_mut("error")?.take();
    let mut error: Box<GatewayError> = serde_json::from_value(error).ok()?;
    error.http_status = http_status;
    Some(error)
}

/// The error for a 401 that ends a stored login. It keeps what the gateway answered.
async fn login_refused(response: Response) -> Error {
    let http_status = response.status().as_u16();
    let answer = body(response, ERROR_LIMIT).await.ok();
    let rpc = answer.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    Error::LoginRefused {
        http_status,
        gateway: rpc.and_then(|mut rpc| gateway_error(&mut rpc, Some(http_status))),
    }
}

async fn deliver(request: RequestBuilder) -> Result<Response> {
    request.send().await.map_err(|error| {
        let mut causes =
            std::iter::successors(std::error::Error::source(&error), |cause| cause.source());
        if causes.any(|cause| cause.is::<InternalAddress>()) {
            "UNSAFE_URL".into()
        } else {
            "NETWORK_ERROR".into()
        }
    })
}

/// Sends a request with its token. A stored login is renewed at most once: before the request if
/// it is about to expire, otherwise after a 401, which then repeats the request. `auth` keeps the
/// renewed login for the requests that follow.
async fn transmit(request: RequestBuilder, auth: &mut Auth) -> Result<Response> {
    let login = match auth {
        Auth::Anonymous => return deliver(request).await,
        Auth::Pinned { token, .. } => return deliver(request.bearer_auth(token)).await,
        Auth::Login(login) => login.as_mut(),
    };
    let response = if login.expires_soon() && login.refresh_token.is_some() {
        *login = oauth::renew(login.clone()).await?;
        deliver(request.bearer_auth(&login.access_token)).await?
    } else {
        let again = request.try_clone().ok_or("REQUEST_NOT_REPEATABLE")?;
        let response = deliver(request.bearer_auth(&login.access_token)).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        *login = match oauth::renew(login.clone()).await {
            Ok(renewed) => renewed,
            // There is nothing to renew it with, so the answer of the gateway is the reason.
            Err(Error::Local(reason)) if reason == "LOGIN_REQUIRED" => {
                return Err(login_refused(response).await);
            }
            Err(error) => return Err(error),
        };
        deliver(again.bearer_auth(&login.access_token)).await?
    };
    if response.status() == StatusCode::UNAUTHORIZED {
        return Err(login_refused(response).await);
    }
    Ok(response)
}

async fn send(request: RequestBuilder, auth: &mut Auth) -> Result<Response> {
    let res = transmit(request, auth).await?;
    if !res.status().is_success() {
        let status = res.status().as_u16();
        let bytes = body(res, ERROR_LIMIT).await?;
        if let Ok(mut rpc) = serde_json::from_slice::<Value>(&bytes)
            && let Some(error) = rpc_error(&mut rpc, Some(status))
        {
            return Err(error);
        }
        return Err(Error::Local(format!("HTTP_{status}")));
    }
    Ok(res)
}

pub(crate) async fn body(mut res: Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| "BODY_READ_FAILED")? {
        if chunk.len() > limit - out.len() {
            return Err("RESPONSE_TOO_LARGE".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) async fn whoami(gateway: &mut Gateway) -> Result<WhoAmI> {
    let request = gateway.request("/api/mcp/whoami", false)?;
    let response = send(request.timeout(Duration::from_secs(30)), &mut gateway.auth).await?;
    WhoAmI::parse(&body(response, WHOAMI_LIMIT).await?)
}

pub(crate) async fn manifest(gateway: &mut Gateway, role: Role, scope: &Scope) -> Result<Vec<u8>> {
    let request = gateway.role_request(role, scope, "/manifest", false)?;
    let response = send(request.timeout(Duration::from_secs(30)), &mut gateway.auth).await?;
    body(response, MANIFEST_LIMIT).await
}

/// Asks for the role's GearUp Remote installer without going through a registered action.
pub(crate) async fn remote_download_info(
    gateway: &mut Gateway,
    session: &Session,
) -> Result<Value> {
    let path = format!("/api/mcp/remote/download-info?role={}", session.role.name());
    let request = scoped(gateway.request(&path, false)?, session.role, &session.scope)?;
    let response = send(request.timeout(Duration::from_secs(30)), &mut gateway.auth).await?;
    serde_json::from_slice(&body(response, ERROR_LIMIT).await?)
        .map_err(|_| "INVALID_REMOTE_INFO".into())
}

/// Asks the gateway where the release at `path` is stored. This is the only request for a release
/// that carries the token. A digest announced with the redirect has to be `sha256`.
pub(crate) async fn release_location(
    gateway: &mut Gateway,
    path: &str,
    sha256: &str,
) -> Result<Url> {
    let request = gateway.request(path, false)?;
    let response = transmit(request.timeout(Duration::from_secs(30)), &mut gateway.auth).await?;
    let status = response.status().as_u16();
    if status != 302 {
        return Err(Error::Local(format!("HTTP_{status}")));
    }
    let announced = response.headers().get_all("x-gearup-release-sha256");
    if announced
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(sha256.as_bytes()))
    {
        return Err("REMOTE_SHA256_MISMATCH".into());
    }
    redirect_target(&response)
}

fn redirect_target(response: &Response) -> Result<Url> {
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .ok_or("INVALID_REDIRECT")?;
    let target = response
        .url()
        .join(location)
        .map_err(|_| "INVALID_REDIRECT")?;
    url(target.as_str())
}

/// Streams a release into `sink`, from where `server` said it is stored. Unless the server is this
/// computer itself, neither it nor a storage host may lead to an unencrypted or internal address,
/// also not through a name that resolves to one.
pub(crate) async fn download_release(
    server: &str,
    target: Url,
    limit: u64,
    sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let local = is_loopback(&url(server)?);
    let allowed = |hop: &Url| local || (hop.scheme() == "https" && !is_internal(hop));
    let client = if local {
        direct()
    } else {
        public_only(SystemResolver)
    };
    follow_release(client, target, allowed, limit, sink).await
}

/// The storage host is not the gateway, so this uses a client of its own and sends neither a token
/// nor a cookie, on any redirect. Every address has to be `allowed` before anything is sent to it.
async fn follow_release(
    client: ClientBuilder,
    mut target: Url,
    allowed: impl Fn(&Url) -> bool,
    limit: u64,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let client = client
        .referer(false)
        .read_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(30 * 60))
        .build()
        .map_err(|_| "CLIENT_INIT_FAILED")?;
    for _ in 0..=MAX_RELEASE_REDIRECTS {
        if !allowed(&target) {
            return Err("UNSAFE_URL".into());
        }
        let mut response = deliver(client.get(target)).await?;
        if response.status().is_redirection() {
            target = redirect_target(&response)?;
            continue;
        }
        if !response.status().is_success() {
            return Err(Error::Local(format!("HTTP_{}", response.status().as_u16())));
        }
        if response.content_length().is_some_and(|len| len > limit) {
            return Err("RESPONSE_TOO_LARGE".into());
        }
        let mut left = limit;
        while let Some(chunk) = response.chunk().await.map_err(|_| "BODY_READ_FAILED")? {
            left = left
                .checked_sub(chunk.len() as u64)
                .ok_or("RESPONSE_TOO_LARGE")?;
            sink(&chunk).map_err(|_| "OUTPUT_WRITE_FAILED")?;
        }
        return Ok(());
    }
    Err("TOO_MANY_REDIRECTS".into())
}

/// Sends one JSON-RPC request to the MCP endpoint of the session's role and returns its `result`.
pub(crate) async fn rpc(
    gateway: &mut Gateway,
    session: &Session,
    method: &str,
    params: Value,
) -> Result<Value> {
    let request = gateway
        .role_request(session.role, &session.scope, "", true)?
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .timeout(Duration::from_secs(60))
        .json(&json!({
            "jsonrpc":"2.0", "id":1, "method":method, "params":params
        }));
    let response = send(request, &mut gateway.auth).await?;
    let status = response.status().as_u16();
    let mut rpc: Value = if is_sse(&response) {
        events(response, |v| Ok(v["id"] == 1))
            .await?
            .ok_or("MISSING_RPC_RESPONSE")?
    } else {
        serde_json::from_slice(&body(response, MAX_TOOL_RESPONSE_BYTES).await?)
            .map_err(|_| "INVALID_RPC")?
    };
    if rpc["jsonrpc"] != "2.0" || rpc["id"] != 1 {
        return Err("INVALID_RPC".into());
    }
    // An answer has a result or an error. One with both, or with neither, says nothing at all.
    match (rpc.get("result").is_some(), rpc.get("error").is_some()) {
        (true, false) => Ok(rpc["result"].take()),
        (false, true) => {
            Err(rpc_error(&mut rpc, Some(status)).unwrap_or_else(|| "INVALID_RPC".into()))
        }
        _ => Err("INVALID_RPC".into()),
    }
}

pub(crate) async fn call(
    gateway: &mut Gateway,
    session: &Session,
    name: &str,
    args: Value,
) -> Result<Value> {
    let params = json!({"name":name,"arguments":args});
    let mut result = rpc(gateway, session, "tools/call", params).await?;
    if result["isError"] == true {
        return Err("GATEWAY_TOOL_FAILED".into());
    }
    if let Some(data) = result.get_mut("structuredContent") {
        return Ok(data.take());
    }
    if let Some(text) = result["content"][0]["text"].as_str()
        && let Ok(value) = serde_json::from_str(text)
    {
        return Ok(value);
    }
    Ok(result)
}

fn is_sse(response: &Response) -> bool {
    response
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.split(';').next() == Some("text/event-stream"))
}

async fn events(
    mut response: Response,
    mut accept: impl FnMut(&Value) -> Result<bool>,
) -> Result<Option<Value>> {
    let mut line = Vec::new();
    let mut data = String::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "SSE_CLOSED")? {
        for b in chunk {
            if b != b'\n' {
                if data.len() + line.len() >= MAX_TOOL_RESPONSE_BYTES {
                    return Err("SSE_TOO_LARGE".into());
                }
                line.push(b);
                continue;
            }
            let text = std::str::from_utf8(&line)
                .map_err(|_| "INVALID_SSE")?
                .trim_end_matches('\r');
            if let Some(part) = text.strip_prefix("data:") {
                data.push_str(part.trim_start());
                data.push('\n');
            } else if text.is_empty() && !data.is_empty() {
                let value = serde_json::from_str(&data).map_err(|_| "INVALID_SSE_JSON")?;
                if accept(&value)? {
                    return Ok(Some(value));
                }
                data.clear();
            }
            line.clear();
        }
    }
    Ok(None)
}

async fn event_stream(gateway: &mut Gateway, session: &Session) -> Result<Response> {
    let request = gateway.role_request(session.role, &session.scope, "", false)?;
    let response = send(
        request
            .timeout(Duration::from_secs(330))
            .header("accept", "text/event-stream"),
        &mut gateway.auth,
    )
    .await?;
    if !is_sse(&response) {
        return Err("EXPECTED_SSE".into());
    }
    Ok(response)
}

pub(crate) async fn next_event(gateway: &mut Gateway, session: &Session) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(30), async {
        events(event_stream(gateway, session).await?, |_| Ok(true))
            .await?
            .ok_or("SSE_CLOSED".into())
    })
    .await
    .map_err(|_| "SSE_TIMEOUT")?
}

pub(crate) async fn live_reload(
    gateway: &mut Gateway,
    session: &Session,
    max_reconnects: u8,
    mut receive: impl FnMut(&Value) -> Result<()>,
) -> Result<()> {
    for attempt in 0..=max_reconnects {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250 << (attempt - 1).min(4))).await;
        }
        let stream = match event_stream(gateway, session).await {
            Err(Error::Local(reason)) if reason == "NETWORK_ERROR" => continue,
            other => other?,
        };
        let result = events(stream, |v| {
            receive(v)?;
            Ok(false)
        })
        .await;
        match result {
            Ok(None) => {}
            Err(Error::Local(reason)) if reason == "SSE_CLOSED" => {}
            Err(error) => return Err(error),
            Ok(Some(_)) => return Ok(()),
        }
    }
    Err("SSE_CLOSED".into())
}

/// The client for an address that `server` signed. It may be on this computer only if the server is
/// too, at the same origin. Any other address has to be encrypted and public.
fn storage_client(server: &str, target: &Url) -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if is_loopback(target) && origin_of(server)? == target.origin().ascii_serialization() {
        return client();
    }
    if target.scheme() != "https" || is_internal(target) {
        return Err("UNSAFE_URL".into());
    }
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = public_only(SystemResolver)
        .build()
        .map_err(|_| "CLIENT_INIT_FAILED")?;
    Ok(CLIENT.get_or_init(|| client))
}

pub async fn download(server: &str, presigned: &str) -> Result<Vec<u8>> {
    let target = url(presigned)?;
    let req = storage_client(server, &target)?
        .get(target)
        .timeout(Duration::from_secs(120));
    body(send(req, &mut Auth::Anonymous).await?, TRANSFER_LIMIT).await
}

pub async fn upload(server: &str, presigned: &str, data: Vec<u8>) -> Result<()> {
    if data.len() > TRANSFER_LIMIT {
        return Err("UPLOAD_TOO_LARGE".into());
    }
    let target = url(presigned)?;
    send(
        storage_client(server, &target)?
            .put(target)
            .timeout(Duration::from_secs(120))
            .body(data),
        &mut Auth::Anonymous,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    /// Without a Content-Length only the running total can stop an endless download.
    #[tokio::test]
    async fn a_release_without_a_length_stops_at_the_limit() {
        for (limit, expected) in [(10, true), (9, false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let target = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let served = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let _ = socket.read(&mut [0; 4096]).unwrap();
                let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789";
                socket.write_all(head.as_bytes()).unwrap();
            });
            let mut got = Vec::new();
            let server = target.to_string();
            let result = download_release(&server, target, limit, |chunk| {
                got.extend_from_slice(chunk);
                Ok(())
            })
            .await;
            served.join().unwrap();
            assert_eq!(result.is_ok(), expected, "{result:?}");
            assert!(got.len() as u64 <= limit);
        }
    }

    /// A client of its own for each request would need a second connection, which nobody accepts.
    #[tokio::test]
    async fn requests_share_one_client() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/file", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            drop(listener);
            for _ in 0..2 {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            }
        });
        for _ in 0..2 {
            assert_eq!(download(&address, &address).await.unwrap(), b"ok");
        }
        served.join().unwrap();
    }

    /// A server on the internet must not use this computer to reach into its own network.
    #[tokio::test]
    async fn a_public_server_cannot_lead_a_download_to_an_internal_address() {
        for (host, internal) in [
            ("localhost", true),
            ("localhost.", true),
            ("app.localhost", true),
            ("127.0.0.1", true),
            ("127.9.9.9", true),
            ("2130706433", true),
            ("0.0.0.0", true),
            ("10.0.0.1", true),
            ("172.16.0.1", true),
            ("172.31.255.255", true),
            ("192.168.1.1", true),
            ("169.254.169.254", true),
            ("[::1]", true),
            ("[::]", true),
            ("[::ffff:127.0.0.1]", true),
            ("[::ffff:10.0.0.1]", true),
            ("[fe80::1]", true),
            ("[fd00::1]", true),
            ("0.1.2.3", true),
            ("100.64.0.1", true),
            ("100.100.100.200", true),
            ("100.127.255.255", true),
            ("192.0.0.8", true),
            ("192.0.2.1", true),
            ("192.88.99.1", true),
            ("198.18.0.1", true),
            ("198.19.255.255", true),
            ("198.51.100.1", true),
            ("203.0.113.1", true),
            ("224.0.0.1", true),
            ("239.255.255.255", true),
            ("240.0.0.1", true),
            ("255.255.255.255", true),
            ("[::127.0.0.1]", true),
            ("[::ffff:100.64.0.1]", true),
            ("[64:ff9b::7f00:1]", true),
            ("[64:ff9b::808:808]", true),
            ("[64:ff9b:1::1]", true),
            ("[100::1]", true),
            ("[2001::1]", true),
            ("[2001:db8::1]", true),
            ("[2002:7f00:1::]", true),
            ("[3fff::1]", true),
            ("[fec0::1]", true),
            ("[ff02::1]", true),
            ("172.32.0.1", false),
            ("8.8.8.8", false),
            ("100.63.255.255", false),
            ("100.128.0.1", false),
            ("198.17.0.1", false),
            ("198.20.0.1", false),
            ("223.255.255.255", false),
            ("[2606:4700::1]", false),
            ("[2001:4860:4860::8888]", false),
            ("[::ffff:8.8.8.8]", false),
            ("localhost.example", false),
            ("storage.example", false),
        ] {
            let target = Url::parse(&format!("https://{host}/file")).unwrap();
            assert_eq!(is_internal(&target), internal, "{host}");
        }
        // Neither address may even be connected to.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        for target in [
            format!("http://{address}/file"),
            format!("https://{address}/file"),
            "http://storage.example/file".to_owned(),
        ] {
            let target = Url::parse(&target).unwrap();
            let result = download_release("https://gearup.kr", target, 10, |_| Ok(())).await;
            let Err(Error::Local(reason)) = result else {
                panic!("{result:?}");
            };
            assert_eq!(reason, "UNSAFE_URL");
        }
        assert!(listener.accept().is_err());
    }

    /// The first address being fine says nothing about where it redirects to.
    #[tokio::test]
    async fn every_redirect_of_a_download_is_checked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let first = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let next = TcpListener::bind("127.0.0.1:0").unwrap();
        next.set_nonblocking(true).unwrap();
        let location = format!("http://{}/file", next.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.read(&mut [0; 4096]).unwrap();
            let head = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(head.as_bytes()).unwrap();
        });
        let port = first.port();
        let result =
            follow_release(direct(), first, |hop| hop.port() == port, 10, |_| Ok(())).await;
        served.join().unwrap();
        assert!(matches!(result, Err(Error::Local(reason)) if reason == "UNSAFE_URL"));
        assert!(next.accept().is_err());
    }

    /// Gives every name the same addresses, as a name server that an attacker controls could.
    struct Answers(Vec<SocketAddr>);

    impl Resolve for Answers {
        fn resolve(&self, _: Name) -> Resolving {
            let answers = self.0.clone();
            Box::pin(async move { Ok(Box::new(answers.into_iter()) as Addrs) })
        }
    }

    fn reason<T: std::fmt::Debug>(result: Result<T>) -> String {
        match result {
            Err(Error::Local(reason)) => reason,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn only_names_with_nothing_but_public_addresses_resolve() {
        let resolve = async |answers: &[&str]| {
            let answers = answers
                .iter()
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0));
            let guard = PublicOnly(Answers(answers.collect()));
            let found = guard.resolve("storage.example".parse().unwrap()).await;
            found.map(|found| found.map(|a| a.ip().to_string()).collect::<Vec<_>>())
        };
        for answers in [
            &["127.0.0.1"][..],
            &["169.254.169.254"],
            &["100.100.100.200"],
            &["::ffff:10.0.0.1"],
            &["64:ff9b::7f00:1"],
            &["8.8.8.8", "127.0.0.1"],
        ] {
            let error = resolve(answers).await.unwrap_err();
            assert!(error.is::<InternalAddress>(), "{answers:?}: {error}");
        }
        let public = ["8.8.8.8", "2606:4700::1"];
        assert_eq!(resolve(&public).await.unwrap(), public);
    }

    /// The URL looks fine, so only the resolver can tell where the name leads.
    #[tokio::test]
    async fn a_name_that_resolves_to_an_internal_address_is_never_connected_to() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listening = listener.local_addr().unwrap();
        let target = Url::parse(&format!("https://storage.example:{}/", listening.port())).unwrap();
        assert!(!is_internal(&target));
        for answers in [
            vec![listening],
            vec![([169, 254, 169, 254], 0).into()],
            vec![([8, 8, 8, 8], 0).into(), listening],
        ] {
            let client = public_only(Answers(answers));
            let allowed = |hop: &Url| hop.scheme() == "https" && !is_internal(hop);
            let result = follow_release(client, target.clone(), allowed, 10, |_| Ok(())).await;
            assert_eq!(reason(result), "UNSAFE_URL");
        }
        assert!(listener.accept().is_err());

        // Without the guard the same answer does reach the listener.
        let client = direct().no_proxy().dns_resolver(Answers(vec![listening]));
        let request = client.build().unwrap().get(target);
        let sent = tokio::spawn(deliver(request.timeout(Duration::from_secs(5))));
        let mut accepted = listener.accept();
        for _ in 0..200 {
            if accepted.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            accepted = listener.accept();
        }
        assert!(accepted.is_ok());
        drop(accepted);
        assert_eq!(reason(sent.await.unwrap()), "NETWORK_ERROR");
    }

    /// Only a server on this computer may sign an address on it, and only its own.
    #[tokio::test]
    async fn presigned_transfers_refuse_internal_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listening = listener.local_addr().unwrap();
        let local = format!("http://{listening}/file");
        for (server, presigned) in [
            ("https://gearup.kr", local.as_str()),
            ("http://127.0.0.1:1", &local),
            ("https://gearup.kr", &format!("https://{listening}/file")),
            ("https://gearup.kr", "https://localhost/file"),
            ("https://gearup.kr", "https://100.64.0.1/file"),
            ("https://gearup.kr", "https://169.254.169.254/file"),
            ("https://gearup.kr", "https://[64:ff9b::7f00:1]/file"),
            (&local, "https://10.0.0.1/file"),
        ] {
            assert_eq!(reason(download(server, presigned).await), "UNSAFE_URL");
            let sent = upload(server, presigned, b"data".to_vec()).await;
            assert_eq!(reason(sent), "UNSAFE_URL", "{presigned}");
        }
        assert!(listener.accept().is_err());
    }

    /// A proxy would look the name up again, out of reach of the guard. The variables are read once
    /// per process, so the test runs itself again with a proxy set.
    #[test]
    fn a_proxy_does_not_get_around_the_resolver() {
        const NAME: &str = "remote_bridge::tests::a_proxy_does_not_get_around_the_resolver";
        if env::var_os("GEARUP_TEST_PROXIED").is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = public_only(Answers(vec![([127, 0, 0, 1], 0).into()]));
            let request = client.build().unwrap().get("https://storage.example/");
            assert_eq!(reason(runtime.block_on(deliver(request))), "UNSAFE_URL");
            return;
        }
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let address = format!("http://{}", proxy.local_addr().unwrap());
        let output = std::process::Command::new(env::current_exe().unwrap())
            .args(["--exact", NAME])
            .env("GEARUP_TEST_PROXIED", "1")
            .envs(["HTTPS_PROXY", "https_proxy", "ALL_PROXY"].map(|name| (name, &address)))
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        let told = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && told.contains("1 passed"),
            "{told}"
        );
        assert!(proxy.accept().is_err());
    }
}
