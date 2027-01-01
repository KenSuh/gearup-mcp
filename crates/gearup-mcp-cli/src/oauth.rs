//! 브라우저 로그인(OAuth 2.1 인가 코드와 PKCE)으로 토큰을 받고, 만료되면 갱신한다.
use crate::{
    Error, Result,
    credentials::{self, Credentials},
    failure, registry_sync, remote_app,
    remote_bridge::{body, client, origin_of, server_url, url},
    session::{self, Role, Snapshot},
};
use axum::{
    Router,
    extract::{RawQuery, State},
    http::{
        StatusCode,
        header::{CACHE_CONTROL, CONNECTION, CONTENT_SECURITY_POLICY, REFERRER_POLICY},
    },
    response::{Html, IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, future::IntoFuture, net::Ipv4Addr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    time::timeout,
};

const CLIENT_ID: &str = "gearup-mcp-cli";
const SCOPE: &str = "mcp";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the last page may take to reach the browser before the command goes on.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const METADATA_LIMIT: usize = 64 * 1024;
const TOKEN_LIMIT: usize = 256 * 1024;

pub(crate) struct LoginOptions {
    pub(crate) role: Option<Role>,
    pub(crate) open_browser: bool,
    pub(crate) wait: Duration,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}

impl Metadata {
    /// Every address has to be on the server itself, so it cannot point the login elsewhere.
    async fn discover(server: &str) -> Result<Self> {
        let response = client()?
            .get(format!("{server}/.well-known/oauth-authorization-server"))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|_| "NETWORK_ERROR")?;
        match response.status().as_u16() {
            200 => {}
            404 => return Err("LOGIN_NOT_SUPPORTED".into()),
            status => return Err(Error::Local(format!("HTTP_{status}"))),
        }
        let metadata: Self = serde_json::from_slice(&body(response, METADATA_LIMIT).await?)
            .map_err(|_| "INVALID_LOGIN_METADATA")?;
        let origin = origin_of(server)?;
        let addresses = [
            &metadata.issuer,
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
        ];
        if !addresses
            .into_iter()
            .all(|address| origin_of(address).is_ok_and(|found| found == origin))
        {
            return Err("LOGIN_ORIGIN_MISMATCH".into());
        }
        if !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
        {
            return Err("LOGIN_PKCE_UNSUPPORTED".into());
        }
        Ok(metadata)
    }
}

/// 32 random bytes in the alphabet that both `state` and a PKCE verifier allow.
fn random() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "LOGIN_RANDOM_FAILED")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier))
}

/// The error codes of OAuth 2.1. Anything else a server or a page sends is not repeated.
fn known_code(code: &str) -> Option<&'static str> {
    [
        "access_denied",
        "invalid_client",
        "invalid_grant",
        "invalid_request",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "unauthorized_client",
        "unsupported_grant_type",
        "unsupported_response_type",
    ]
    .into_iter()
    .find(|known| *known == code)
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    token_type: String,
    expires_in: u64,
    refresh_token: Option<String>,
}

impl TokenReply {
    fn usable(&self) -> bool {
        let sendable =
            |token: &str| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
        self.token_type.eq_ignore_ascii_case("bearer")
            && sendable(&self.access_token)
            && self.refresh_token.as_deref().is_none_or(sendable)
    }
}

/// Posts a grant to the token endpoint. A refusal becomes `refused`. An endpoint that is not
/// reachable or has a fault of its own says nothing about the login, so that stays a separate error.
async fn request_tokens(
    endpoint: &str,
    grant: &[(&str, &str)],
    refused: &'static str,
) -> Result<TokenReply> {
    // `Url` already brings the form encoding, so no other crate is needed for it.
    let mut form = url(endpoint)?;
    form.set_query(None);
    form.query_pairs_mut().extend_pairs(grant);
    let response = client()?
        .post(endpoint)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .timeout(REQUEST_TIMEOUT)
        .body(form.query().unwrap_or_default().to_owned())
        .send()
        .await
        .map_err(|_| "NETWORK_ERROR")?;
    let status = response.status();
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        return Err(Error::Local(format!("HTTP_{}", status.as_u16())));
    }
    let bytes = body(response, TOKEN_LIMIT).await?;
    let refusal = |code| Error::OAuth {
        reason: refused,
        code,
    };
    if !status.is_success() {
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        return Err(refusal(answer["error"].as_str().and_then(known_code)));
    }
    serde_json::from_slice(&bytes)
        .ok()
        .filter(TokenReply::usable)
        .ok_or_else(|| refusal(None))
}

/// Exchanges the refresh token of `stale` for a new login and stores it.
pub(crate) async fn renew(stale: Credentials) -> Result<Credentials> {
    // A caller may stop waiting. The server has used up the old refresh token by then, so the new
    // one still has to be stored.
    tokio::spawn(renew_stored(stale))
        .await
        .map_err(|_| "TOKEN_REFRESH_FAILED")?
}

async fn renew_stored(stale: Credentials) -> Result<Credentials> {
    let held = credentials::lock().await?;
    let mut login = Credentials::load()?.ok_or("LOGIN_REQUIRED")?;
    if login.login_id != stale.login_id {
        // The user signed in again. The request was made for the account before.
        return Err("SESSION_CHANGED".into());
    }
    if login.access_token != stale.access_token {
        // Another request or process renewed it.
        return Ok(login);
    }
    let refresh_token = login.refresh_token.as_deref().ok_or("LOGIN_REQUIRED")?;
    let grant = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", &login.client_id),
    ];
    let reply = request_tokens(&login.token_endpoint, &grant, "LOGIN_REQUIRED").await?;
    login.access_token = reply.access_token;
    login.expires_at_epoch_secs = credentials::now().saturating_add(reply.expires_in);
    // A server that does not rotate the refresh token leaves it out.
    login.refresh_token = reply.refresh_token.or(login.refresh_token);
    login.save(&held)?;
    Ok(login)
}

/// What the browser brought back, and where to say whether the login worked.
struct Callback {
    code: Result<String>,
    finished: oneshot::Sender<bool>,
}

struct Expected {
    state: String,
    callbacks: mpsc::Sender<Callback>,
}

impl Expected {
    /// What the answer to this login says, or `None` if the request does not carry its state.
    fn answer(&self, query: &str) -> Option<Result<String>> {
        let query = Url::parse(&format!("http://127.0.0.1/?{query}")).ok()?;
        let find = |name: &str| {
            query
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        // Without the state, neither a code nor an error says anything about this login.
        let state = find("state").unwrap_or_default();
        if !bool::from(state.as_bytes().ct_eq(self.state.as_bytes())) {
            return None;
        }
        if let Some(code) = find("error") {
            return Some(Err(Error::OAuth {
                reason: "LOGIN_DENIED",
                code: known_code(&code),
            }));
        }
        Some(
            find("code")
                .filter(|code| !code.is_empty())
                .ok_or_else(|| "LOGIN_CODE_MISSING".into()),
        )
    }
}

/// A static page. Nothing from the request is repeated in it.
fn page(status: StatusCode, korean: &str, english: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>GearUp MCP</title></head>\
         <body><h1>{korean}</h1><p lang=\"en\">{english}</p></body></html>"
    );
    let headers = [
        (CACHE_CONTROL, "no-store"),
        (CONNECTION, "close"),
        (CONTENT_SECURITY_POLICY, "default-src 'none'"),
        (REFERRER_POLICY, "no-referrer"),
    ];
    (status, headers, Html(html)).into_response()
}

async fn callback(State(expected): State<Arc<Expected>>, RawQuery(query): RawQuery) -> Response {
    let Some(code) = expected.answer(query.as_deref().unwrap_or_default()) else {
        // Anything on this computer can send this, so it must not end the login that is waiting.
        return page(
            StatusCode::BAD_REQUEST,
            "진행 중인 로그인과 맞지 않는 응답입니다. 터미널에 표시된 주소에서 로그인해 주세요.",
            "This response does not belong to the current sign-in. Use the address in the terminal.",
        );
    };
    let refusal = code.as_ref().err().map(|error| match error {
        Error::OAuth { .. } => page(
            StatusCode::BAD_REQUEST,
            "GearUp MCP 로그인이 취소되었거나 거부되었습니다. 터미널을 확인해 주세요.",
            "The GearUp MCP sign-in was cancelled or refused. Check the terminal.",
        ),
        _ => page(
            StatusCode::BAD_REQUEST,
            "잘못된 로그인 응답입니다. 터미널에서 gearup login을 다시 실행해 주세요.",
            "This sign-in response is not valid. Run gearup login again in the terminal.",
        ),
    });
    let (finished, outcome) = oneshot::channel();
    if expected
        .callbacks
        .try_send(Callback { code, finished })
        .is_err()
    {
        return page(
            StatusCode::GONE,
            "이미 처리된 로그인 요청입니다.",
            "This sign-in has already been handled.",
        );
    }
    if let Some(refusal) = refusal {
        return refusal;
    }
    // Say that it worked only once the tokens are stored.
    if outcome.await == Ok(true) {
        page(
            StatusCode::OK,
            "GearUp MCP 로그인이 완료되었습니다. 이 창을 닫아도 됩니다.",
            "You are signed in to GearUp MCP. You can close this window.",
        )
    } else {
        page(
            StatusCode::BAD_GATEWAY,
            "GearUp MCP 로그인을 마치지 못했습니다. 터미널을 확인해 주세요.",
            "The GearUp MCP sign-in did not finish. Check the terminal.",
        )
    }
}

/// Lets the user sign in with the browser and stores the tokens. Returns the session they replaced.
async fn authorize(server: &str, open_browser: bool, wait: Duration) -> Result<Snapshot> {
    credentials::prepare()?;
    session::prepare()?;
    let metadata = Metadata::discover(server).await?;
    let (state, verifier) = (random()?, random()?);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| "BIND_FAILED")?;
    let port = listener.local_addr().map_err(|_| "BIND_FAILED")?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let mut sign_in_page = url(&metadata.authorization_endpoint)?;
    sign_in_page.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", &redirect_uri),
        ("code_challenge", &challenge(&verifier)),
        ("code_challenge_method", "S256"),
        ("state", &state),
        ("scope", SCOPE),
    ]);

    let (callbacks, mut arrivals) = mpsc::channel(1);
    let router = Router::new()
        .route("/callback", get(callback))
        .with_state(Arc::new(Expected { state, callbacks }));
    let (stop, stopped) = oneshot::channel::<()>();
    let mut serving = tokio::spawn(
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .into_future(),
    );

    eprintln!("브라우저에서 GearUp에 로그인하세요 / Sign in to GearUp in your browser:");
    eprintln!("{sign_in_page}");
    let result = async {
        if open_browser && remote_app::open_sign_in_page(&sign_in_page).await.is_err() {
            eprintln!("브라우저를 열지 못했습니다. 위 주소를 직접 여세요 / Open the address above yourself.");
        }
        let arrival = timeout(wait, arrivals.recv())
            .await
            .map_err(|_| "LOGIN_TIMEOUT")?
            .ok_or("LOGIN_CALLBACK_FAILED")?;
        arrivals.close();
        let code = arrival.code?;
        let stored = exchange(server, &metadata, &code, &redirect_uri, &verifier).await;
        let _ = arrival.finished.send(stored.is_ok());
        stored
    }
    .await;
    drop(stop);
    if timeout(CLOSE_TIMEOUT, &mut serving).await.is_err() {
        serving.abort();
    }
    result
}

async fn exchange(
    server: &str,
    metadata: &Metadata,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<Snapshot> {
    let grant = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", CLIENT_ID),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ];
    let reply = request_tokens(&metadata.token_endpoint, &grant, "LOGIN_EXCHANGE_FAILED").await?;
    let login = Credentials {
        login_id: random()?,
        server: server.to_owned(),
        origin: origin_of(server)?,
        token_endpoint: metadata.token_endpoint.clone(),
        client_id: CLIENT_ID.to_owned(),
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        expires_at_epoch_secs: credentials::now().saturating_add(reply.expires_in),
    };
    let held = credentials::lock().await?;
    session::replace_login(|| login.save(&held))
}

/// Signs in, then syncs the account's role and scope. If only the sync fails, the login stays and
/// the answer says both. `loggedIn` is false if the server turned the new login itself down.
pub(crate) async fn login(server: &str, options: LoginOptions) -> Result<Value> {
    if env::var_os("GEARUP_TOKEN").is_some() {
        // Every request would keep using that token, so the login would seem to have no effect.
        return Err("TOKEN_ENV_CONFLICT".into());
    }
    let server = server_url(server)?;
    let previous = authorize(&server, options.open_browser, options.wait).await?;
    let mut value = registry_sync::sign_in(&server, options.role, &previous)
        .await
        .unwrap_or_else(failure);
    let refused = matches!(
        value["error"].as_str(),
        Some("LOGIN_REQUIRED" | "MCP_UNAUTHENTICATED" | "HTTP_401")
    );
    value["loggedIn"] = json!(!refused);
    value["server"] = json!(server);
    Ok(value)
}

/// Removes the stored login and the session. Succeeds if there is nothing to remove.
pub(crate) async fn logout() -> Result<Value> {
    let login = credentials::remove().await;
    session::remove()?;
    login?;
    Ok(json!({"ok":true,"loggedOut":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of RFC 7636, appendix B.
    #[test]
    fn the_challenge_is_s256() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let (one, other) = (random().unwrap(), random().unwrap());
        assert_eq!(one.len(), 43);
        assert_ne!(one, other);
    }
}
