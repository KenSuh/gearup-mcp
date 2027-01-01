use crate::{
    Error, Result,
    credentials::{Credentials, Stored},
    oauth,
    session::{Role, Scope, Session},
    whoami::WhoAmI,
};
use reqwest::{Client, RequestBuilder, Response, StatusCode, Url};
use serde_json::{Value, json};
use std::{env, io, net::IpAddr, sync::OnceLock, time::Duration};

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

/// Whether the host is this computer or an address of a private network. Names are not resolved.
fn is_internal(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    match ip_literal(url).map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(ip)) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
        }
        Some(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
        None => false,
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

/// The client of this process for everything but installer downloads, which have their own. It holds
/// no token or cookie. Each request brings those itself.
pub(crate) fn client() -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        // Node closes an idle connection after 5 seconds. A POST sent at that moment would fail.
        .pool_idle_timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| "CLIENT_INIT_FAILED")?;
    Ok(CLIENT.get_or_init(|| client))
}

fn configured_origin() -> Result<Option<String>> {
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

pub(crate) fn rpc_error(rpc: &mut Value) -> Option<Error> {
    let error = rpc.get_mut("error")?.take();
    serde_json::from_value(error).ok().map(Error::Gateway)
}

async fn deliver(request: RequestBuilder) -> Result<Response> {
    request.send().await.map_err(|_| "NETWORK_ERROR".into())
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
        *login = oauth::renew(login.clone()).await?;
        deliver(again.bearer_auth(&login.access_token)).await?
    };
    if response.status() == StatusCode::UNAUTHORIZED {
        return Err("LOGIN_REQUIRED".into());
    }
    Ok(response)
}

async fn send(request: RequestBuilder, auth: &mut Auth) -> Result<Response> {
    let res = transmit(request, auth).await?;
    if !res.status().is_success() {
        let status = res.status().as_u16();
        let bytes = body(res, ERROR_LIMIT).await?;
        if let Ok(mut rpc) = serde_json::from_slice::<Value>(&bytes)
            && let Some(error) = rpc_error(&mut rpc)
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
/// computer itself, neither it nor a storage host may lead to an unencrypted or internal address.
pub(crate) async fn download_release(
    server: &str,
    target: Url,
    limit: u64,
    sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let local = is_loopback(&url(server)?);
    let allowed = |hop: &Url| local || (hop.scheme() == "https" && !is_internal(hop));
    follow_release(target, allowed, limit, sink).await
}

/// The storage host is not the gateway, so this uses a client of its own and sends neither a token
/// nor a cookie, on any redirect. Every address has to be `allowed` before anything is sent to it.
async fn follow_release(
    mut target: Url,
    allowed: impl Fn(&Url) -> bool,
    limit: u64,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(30 * 60))
        .build()
        .map_err(|_| "CLIENT_INIT_FAILED")?;
    for _ in 0..=MAX_RELEASE_REDIRECTS {
        if !allowed(&target) {
            return Err("UNSAFE_URL".into());
        }
        let mut response = client
            .get(target)
            .send()
            .await
            .map_err(|_| "NETWORK_ERROR")?;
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

pub(crate) async fn call(
    gateway: &mut Gateway,
    session: &Session,
    name: &str,
    args: Value,
) -> Result<Value> {
    let request = gateway
        .role_request(session.role, &session.scope, "", true)?
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .timeout(Duration::from_secs(60))
        .json(&json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":name,"arguments":args}
        }));
    let response = send(request, &mut gateway.auth).await?;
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
    if rpc.get("error").is_some() {
        return Err(rpc_error(&mut rpc).unwrap_or_else(|| "INVALID_RPC".into()));
    }
    let result = rpc.get_mut("result").ok_or("INVALID_RPC")?;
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
    Ok(result.take())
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

pub async fn download(presigned: &str) -> Result<Vec<u8>> {
    let req = client()?
        .get(url(presigned)?)
        .timeout(Duration::from_secs(120));
    body(send(req, &mut Auth::Anonymous).await?, TRANSFER_LIMIT).await
}

pub async fn upload(presigned: &str, data: Vec<u8>) -> Result<()> {
    if data.len() > TRANSFER_LIMIT {
        return Err("UPLOAD_TOO_LARGE".into());
    }
    send(
        client()?
            .put(url(presigned)?)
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
            assert_eq!(download(&address).await.unwrap(), b"ok");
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
            ("172.32.0.1", false),
            ("8.8.8.8", false),
            ("[2606:4700::1]", false),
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
        let result = follow_release(first, |hop| hop.port() == port, 10, |_| Ok(())).await;
        served.join().unwrap();
        assert!(matches!(result, Err(Error::Local(reason)) if reason == "UNSAFE_URL"));
        assert!(next.accept().is_err());
    }
}
