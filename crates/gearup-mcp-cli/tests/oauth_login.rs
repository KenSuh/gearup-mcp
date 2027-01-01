//! 브라우저 로그인, 토큰 보관·갱신과 로그아웃을 모의 OAuth·MCP 서버로 끝까지 확인하는 통합 시험.
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::{TempDir, tempdir};

const METADATA: &str = "GET /.well-known/oauth-authorization-server";
const TOKEN: &str = "POST /api/mcp/oauth/token";
const WHOAMI: &str = "GET /api/mcp/whoami";
const MANIFEST: &str = "GET /mcp/demand/manifest";
const CALL: &str = "POST /mcp/demand";
const WATCH: &str = "GET /mcp/demand";
const REMOTE_INFO: &str = "GET /api/mcp/remote/download-info?role=demand";
const RELEASE: &str = "GET /downloads/remote/win-x64/GearUpRemote.exe";
/// The valid token of another account that signs in while a command is under way.
const OTHER_TOKEN: &str = "another-secret-1";
const CODE: &str = "one-time-code";
const DONE: &str = "GearUp MCP 로그인이 완료되었습니다. 이 창을 닫아도 됩니다.";

struct Request {
    line: String,
    headers: String,
    body: String,
}

impl Request {
    fn bears(&self, token: &str) -> bool {
        self.headers
            .contains(&format!("authorization: Bearer {token}\r\n"))
    }
}

type Act = Box<dyn FnOnce() + Send>;

/// What the mock knows and how it behaves. Tokens are `access-secret-N` and `refresh-secret-N`.
struct Gateway {
    /// The number in the only tokens that are valid now. 0 before the first login.
    issued: u32,
    expires_in: u64,
    /// The authorization request that the test read from the command's output.
    asked: HashMap<String, String>,
    metadata: Value,
    metadata_status: u16,
    /// Answers the token endpoint with this instead.
    token_fault: Option<(u16, Value)>,
    rotates: bool,
    /// Turns every token down.
    locked_out: bool,
    /// The JSON-RPC code of the answer to a token that is turned down.
    refusal: i32,
    /// Refuses every refresh token.
    refuses_renewal: bool,
    roles: Value,
    default_role: Value,
    /// The actions in the manifest.
    actions: Value,
    /// The path of the server's address, such as `/base`. Nothing is served outside it.
    base: String,
    /// Runs once while the named request is being answered.
    meanwhile: Option<(&'static str, Act)>,
    log: Vec<Request>,
}

impl Gateway {
    fn token_reply(&mut self, form: &HashMap<String, String>) -> (u16, Value) {
        if let Some(fault) = &self.token_fault {
            return fault.clone();
        }
        let given = |key: &str| form.get(key).cloned().unwrap_or_default();
        let granted = given("client_id") == "gearup-mcp-cli"
            && match given("grant_type").as_str() {
                "authorization_code" => {
                    given("code") == CODE
                        && given("redirect_uri") == self.asked["redirect_uri"]
                        && s256(&given("code_verifier")) == self.asked["code_challenge"]
                }
                "refresh_token" => {
                    given("refresh_token") == format!("refresh-secret-{}", self.issued)
                }
                _ => false,
            };
        if !granted {
            return (400, json!({"error":"invalid_grant"}));
        }
        let refreshing = given("grant_type") == "refresh_token";
        if refreshing && self.refuses_renewal {
            return (400, json!({"error":"invalid_grant"}));
        }
        self.issued += 1;
        let mut reply = json!({"access_token":format!("access-secret-{}", self.issued),
            "token_type":"Bearer","expires_in":self.expires_in,"scope":"mcp"});
        if self.rotates || !refreshing {
            reply["refresh_token"] = json!(format!("refresh-secret-{}", self.issued));
        }
        (200, reply)
    }

    fn answer(&mut self, request: &Request) -> (u16, String) {
        let Some(line) = request.line.split_once(' ').and_then(|(method, path)| {
            Some(format!("{method} {}", path.strip_prefix(&self.base)?))
        }) else {
            return (404, String::new());
        };
        if let Some((_, act)) = self.meanwhile.take_if(|(at, _)| *at == line) {
            act();
        }
        match line.as_str() {
            METADATA => return (self.metadata_status, self.metadata.to_string()),
            TOKEN => {
                assert!(
                    request
                        .headers
                        .contains("content-type: application/x-www-form-urlencoded")
                );
                let (status, reply) = self.token_reply(&pairs(&request.body));
                return (status, reply.to_string());
            }
            _ => {}
        }
        let issued = format!("access-secret-{}", self.issued);
        let accepted = [issued.as_str(), OTHER_TOKEN]
            .iter()
            .any(|token| request.bears(token));
        if self.locked_out || !accepted {
            let error = json!({"jsonrpc":"2.0","id":null,
                "error":{"code":self.refusal,"message":"MCP_UNAUTHENTICATED"}});
            return (401, error.to_string());
        }
        let reply = match line.as_str() {
            WHOAMI => json!({"sub":"subject","defaultRole":self.default_role,"roles":self.roles}),
            MANIFEST => manifest("demand", &self.actions),
            "GET /mcp/supplier/manifest" => manifest("supplier", &json!([])),
            CALL => json!({"jsonrpc":"2.0","id":1,
                "result":{"structuredContent":{"ok":true,"kind":"x","id":"101"}}}),
            REMOTE_INFO => json!({"enabled":true,"available":true,"role":"demand",
                "remoteRole":"host","artifactKind":"portable","fileName":"GearUpRemote.exe",
                "downloadPath":"/downloads/remote/win-x64/GearUpRemote.exe",
                "launchPath":"/remote/launch","sha256":"0".repeat(64)}),
            // A stream that ends at once, so the client connects again.
            WATCH => return (200, String::new()),
            _ => return (404, String::new()),
        };
        (200, reply.to_string())
    }
}

fn manifest(role: &str, actions: &Value) -> Value {
    let mut manifest = json!({"role":role,
        "byoAgentPhases":["context_fetch","agent_local","validate_save"],"actions":actions});
    let digest = format!("{:x}", Sha256::digest(manifest.to_string()));
    manifest["manifestSha256"] = json!(digest);
    manifest
}

fn demand() -> Value {
    json!({"role":"demand","activeScopeId":"101","activeAccess":"owner",
        "companies":[{"tenantId":"101","companyName":"Own","access":"owner"}]})
}

fn supplier() -> Value {
    json!({"role":"supplier","activeScopeId":"SUP001","activeAccess":"owner",
        "suppliers":[{"supplierCode":"SUP001","access":"owner"}]})
}

fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier))
}

fn pairs(query: &str) -> HashMap<String, String> {
    let url = Url::parse(&format!("http://localhost/?{query}")).unwrap();
    url.query_pairs().into_owned().collect()
}

struct Mock {
    url: String,
    gateway: Arc<Mutex<Gateway>>,
}

impl Mock {
    fn new() -> Self {
        Self::under("")
    }

    fn under(base: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}{base}", listener.local_addr().unwrap());
        let metadata = json!({"issuer":url,
            "authorization_endpoint":format!("{url}/mcp/oauth/authorize"),
            "token_endpoint":format!("{url}/api/mcp/oauth/token"),
            "registration_endpoint":format!("{url}/api/mcp/oauth/register"),
            "response_types_supported":["code"],
            "grant_types_supported":["authorization_code","refresh_token"],
            "code_challenge_methods_supported":["S256"],
            "token_endpoint_auth_methods_supported":["none"]});
        let gateway = Arc::new(Mutex::new(Gateway {
            issued: 0,
            expires_in: 3600,
            asked: HashMap::new(),
            metadata,
            metadata_status: 200,
            token_fault: None,
            rotates: true,
            locked_out: false,
            refusal: -32001,
            refuses_renewal: false,
            roles: json!([demand()]),
            default_role: Value::Null,
            actions: json!([]),
            base: base.to_owned(),
            meanwhile: None,
            log: Vec::new(),
        }));
        let served = gateway.clone();
        thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                let Some(request) = read(&socket) else {
                    continue;
                };
                let mut gateway = served.lock().unwrap();
                let (status, content) = gateway.answer(&request);
                let kind = if request.line == WATCH {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                gateway.log.push(request);
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Mock\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",
                    content.len()
                );
            }
        });
        Self { url, gateway }
    }

    fn set(&self, change: impl FnOnce(&mut Gateway)) {
        change(&mut self.gateway.lock().unwrap());
    }

    fn lines(&self) -> Vec<String> {
        let gateway = self.gateway.lock().unwrap();
        gateway.log.iter().map(|r| r.line.clone()).collect()
    }

    fn count(&self, line: &str) -> usize {
        self.lines().iter().filter(|l| *l == line).count()
    }

    fn forget(&self) {
        self.set(|gateway| gateway.log.clear());
    }

    fn sent(&self, text: &str) -> bool {
        let gateway = self.gateway.lock().unwrap();
        let mut log = gateway.log.iter();
        log.any(|r| r.headers.contains(text) || r.body.contains(text) || r.line.contains(text))
    }
}

fn read(socket: &TcpStream) -> Option<Request> {
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(socket);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        if reader.read_line(&mut headers).ok()? == 0 {
            return None;
        }
    }
    let length = headers
        .lines()
        .find_map(|l| l.strip_prefix("content-length: ")?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        line: headers.lines().next()?.trim_end_matches(" HTTP/1.1").into(),
        headers,
        body: String::from_utf8(body).ok()?,
    })
}

struct Cli {
    dir: Arc<TempDir>,
    session: &'static str,
}

impl Cli {
    fn new() -> Self {
        Self {
            dir: Arc::new(tempdir().unwrap()),
            session: "session.json",
        }
    }

    /// The same login with a session file of its own.
    fn sibling(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            session: "sibling.json",
        }
    }

    /// A folder that does not exist until something is saved.
    fn home(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn session_path(&self) -> PathBuf {
        self.home().join(self.session)
    }

    fn credentials_path(&self) -> PathBuf {
        self.home().join("credentials.json")
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gearup"));
        cmd.current_dir(self.dir.path())
            .env("GEARUP_SESSION_FILE", self.session_path());
        for name in [
            "GEARUP_CREDENTIALS_FILE",
            "GEARUP_SERVER",
            "GEARUP_FILE_ROOT",
            "GEARUP_TOKEN",
            "GEARUP_TOKEN_ORIGIN",
        ] {
            cmd.env_remove(name);
        }
        cmd
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        finish(self.command().args(args), code)
    }

    fn login(&self, mock: &Mock, extra: &[&str]) -> Login {
        let mut cmd = self.command();
        cmd.args(["login", "--server", &mock.url, "--no-open"])
            .args(extra);
        Login::start(&mut cmd)
    }

    /// Signs in the way a user would, without looking at the steps.
    fn signed_in(&self, mock: &Mock) {
        let value = self.login(mock, &[]).approve(mock).finish(0);
        assert_eq!(value["loggedIn"], true);
        mock.forget();
    }

    fn credentials(&self) -> Value {
        json_file(&self.credentials_path())
    }

    fn edit_credentials(&self, key: &str, value: Value) {
        let mut saved = self.credentials();
        saved[key] = value;
        fs::write(self.credentials_path(), saved.to_string()).unwrap();
    }

    fn mcp(&self, calls: &[(&str, Value)]) -> Vec<Value> {
        let call = |(name, args): &(&str, Value)| {
            let params = json!({"name":name,"arguments":args});
            ("tools/call", params)
        };
        let replies = self.requests(&calls.iter().map(call).collect::<Vec<_>>());
        let content = |reply: &Value| reply["result"]["structuredContent"].clone();
        replies.iter().map(content).collect()
    }

    fn requests(&self, requests: &[(&str, Value)]) -> Vec<Value> {
        let mut child = self
            .command()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let init = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26",
            "capabilities":{},"clientInfo":{"name":"oauth","version":"1"}}});
        writeln!(input, "{init}").unwrap();
        output.next().unwrap().unwrap();
        let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        writeln!(input, "{ready}").unwrap();
        // All of them are sent before any answer is read, so the server handles them together.
        for (id, (method, params)) in requests.iter().enumerate() {
            let request = json!({"jsonrpc":"2.0","id":id + 1,"method":method,"params":params});
            writeln!(input, "{request}").unwrap();
        }
        let mut replies: Vec<Value> = (0..requests.len())
            .map(|_| serde_json::from_str(&output.next().unwrap().unwrap()).unwrap())
            .collect();
        replies.sort_by_key(|reply| reply["id"].as_u64());
        child.kill().unwrap();
        child.wait().unwrap();
        replies
    }
}

fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn finish(cmd: &mut Command, code: i32) -> Value {
    value(&cmd.arg("--json").output().unwrap(), code)
}

/// Reads the answer. No command may ever print a token.
fn value(out: &Output, code: i32) -> Value {
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains("-secret-"), "{text}");
        assert!(!text.contains(CODE), "{text}");
    }
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

/// A running `gearup login` whose sign-in address has been read from stderr.
struct Login {
    child: Child,
    stderr: BufReader<std::process::ChildStderr>,
    printed: String,
    address: Url,
}

impl Login {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut printed = String::new();
        let address = loop {
            let mut line = String::new();
            assert_ne!(stderr.read_line(&mut line).unwrap(), 0, "{printed}");
            printed.push_str(&line);
            if line.starts_with("http") {
                break Url::parse(line.trim()).unwrap();
            }
        };
        Self {
            child,
            stderr,
            printed,
            address,
        }
    }

    fn asked(&self) -> HashMap<String, String> {
        self.address.query_pairs().into_owned().collect()
    }

    /// Plays the browser that returns from the sign-in page.
    fn visit(&self, query: &[(&str, &str)]) -> String {
        let mut target = Url::parse(&self.asked()["redirect_uri"]).unwrap();
        target.query_pairs_mut().extend_pairs(query);
        self.get(&target)
    }

    fn get(&self, target: &Url) -> String {
        let mut socket = TcpStream::connect(("127.0.0.1", target.port().unwrap())).unwrap();
        let path = format!("{}?{}", target.path(), target.query().unwrap_or_default());
        write!(
            socket,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut page = String::new();
        socket.read_to_string(&mut page).unwrap();
        assert!(!page.contains("-secret-") && !page.contains(CODE), "{page}");
        page
    }

    fn approve(self, mock: &Mock) -> Self {
        let asked = self.asked();
        let state = asked["state"].clone();
        mock.set(|gateway| gateway.asked = asked);
        let page = self.visit(&[("code", CODE), ("state", &state)]);
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains(DONE), "{page}");
        self
    }

    fn finish(mut self, code: i32) -> Value {
        self.stderr.read_to_string(&mut self.printed).unwrap();
        let mut out = self.child.wait_with_output().unwrap();
        out.stderr = self.printed.into_bytes();
        value(&out, code)
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn assert_private(cli: &Cli) {
    assert_eq!(mode(&cli.credentials_path()), 0o600);
    assert_eq!(mode(&cli.home()), 0o700);
}

#[cfg(not(unix))]
fn assert_private(_: &Cli) {}

const EXPIRED: u64 = 1;

fn taxonomy(cli: &Cli, code: i32) -> Value {
    cli.run(&["taxonomy", "list", "x"], code)
}

#[test]
fn login_stores_the_tokens_and_syncs_the_account() {
    let mock = Mock::new();
    let cli = Cli::new();
    let login = cli.login(&mock, &[]);
    let asked = login.asked();
    assert_eq!(login.address.path(), "/mcp/oauth/authorize");
    assert_eq!(
        login.address.origin(),
        Url::parse(&mock.url).unwrap().origin()
    );
    for (key, expected) in [
        ("response_type", "code"),
        ("client_id", "gearup-mcp-cli"),
        ("code_challenge_method", "S256"),
        ("scope", "mcp"),
    ] {
        assert_eq!(asked[key], expected);
    }
    let redirect = Url::parse(&asked["redirect_uri"]).unwrap();
    assert_eq!(redirect.host_str(), Some("127.0.0.1"));
    assert_eq!(redirect.path(), "/callback");
    // 32 bytes as base64url without padding.
    assert_eq!(asked["state"].len(), 43);
    assert_eq!(asked["code_challenge"].len(), 43);
    assert!(!cli.credentials_path().exists());

    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // The mock only grants a token if the verifier hashes to the challenge in the address.
    let value = login.approve(&mock).finish(0);
    assert_eq!(value["ok"], true);
    assert_eq!(value["loggedIn"], true);
    assert_eq!(value["server"], mock.url);
    assert_eq!(value["role"], "demand");
    assert_eq!(value["scope"]["company"], "101");
    assert_eq!(mock.lines(), [METADATA, TOKEN, WHOAMI, MANIFEST]);

    let saved = cli.credentials();
    let expires = saved["expiresAtEpochSecs"].as_u64().unwrap();
    assert!((started + 3600..started + 3660).contains(&expires));
    let login_id = saved["loginId"].as_str().unwrap();
    assert_eq!(login_id.len(), 43);
    assert_eq!(
        saved,
        json!({"loginId":login_id,"server":mock.url,"origin":mock.url,"tokenEndpoint":format!("{}/api/mcp/oauth/token", mock.url),
            "clientId":"gearup-mcp-cli","accessToken":"access-secret-1",
            "refreshToken":"refresh-secret-1","expiresAtEpochSecs":expires})
    );
    assert_private(&cli);
    let session = fs::read_to_string(cli.session_path()).unwrap();
    assert!(!session.contains("-secret-"));
    // The pin belongs to GEARUP_TOKEN, and a login must not set it.
    assert!(!session.contains("tokenOrigin"));

    // Later commands use the login without any variable.
    assert_eq!(taxonomy(&cli, 0)["ok"], true);
    assert_eq!(cli.run(&["status"], 0)["company"], "101");
    assert_eq!(cli.run(&["whoami"], 0)["source"], "gateway");
    let replies = cli.mcp(&[("catalog.list_taxonomies", json!({"kind":"x"}))]);
    assert_eq!(replies[0]["ok"], true);
    assert_eq!(mock.count(TOKEN), 1, "a fresh token is not renewed");
}

/// Anything on this computer can reach the callback, so a request without the state of the login is
/// refused and changes nothing: the login keeps waiting for its own answer.
#[test]
fn a_callback_that_does_not_belong_to_the_login_does_not_end_it() {
    let wrong = "A".repeat(43);
    let mock = Mock::new();
    let cli = Cli::new();
    let login = cli.login(&mock, &[]);
    for answer in [Some(("code", CODE)), Some(("error", "access_denied")), None] {
        for state in [None, Some(""), Some(wrong.as_str())] {
            let query: Vec<_> = answer
                .into_iter()
                .chain(state.map(|state| ("state", state)))
                .collect();
            let page = login.visit(&query);
            assert!(page.starts_with("HTTP/1.1 400"), "{query:?}: {page}");
            assert!(!page.contains(DONE), "{page}");
            assert_eq!(mock.lines(), [METADATA], "no code may be exchanged");
            assert!(!cli.credentials_path().exists());
        }
    }
    let value = login.approve(&mock).finish(0);
    assert_eq!(value["loggedIn"], true);
    assert_eq!(value["company"], "101");
    assert_eq!(mock.lines(), [METADATA, TOKEN, WHOAMI, MANIFEST]);
}

#[test]
fn other_paths_do_not_use_up_the_callback() {
    let mock = Mock::new();
    let cli = Cli::new();
    let login = cli.login(&mock, &[]);
    let redirect = Url::parse(&login.asked()["redirect_uri"]).unwrap();
    let page = login.get(&redirect.join("/favicon.ico").unwrap());
    assert!(page.starts_with("HTTP/1.1 404"), "{page}");
    assert_eq!(login.approve(&mock).finish(0)["loggedIn"], true);
}

#[test]
fn metadata_has_to_stay_on_the_server() {
    let cases = [
        (
            "issuer",
            json!("https://evil.example"),
            "LOGIN_ORIGIN_MISMATCH",
        ),
        (
            "authorization_endpoint",
            json!("https://evil.example/a"),
            "LOGIN_ORIGIN_MISMATCH",
        ),
        (
            "token_endpoint",
            json!("https://evil.example/t"),
            "LOGIN_ORIGIN_MISMATCH",
        ),
        // The same machine on another port is another origin.
        (
            "token_endpoint",
            json!("http://127.0.0.1:1/t"),
            "LOGIN_ORIGIN_MISMATCH",
        ),
        (
            "token_endpoint",
            json!("file:///etc/passwd"),
            "LOGIN_ORIGIN_MISMATCH",
        ),
        ("token_endpoint", Value::Null, "INVALID_LOGIN_METADATA"),
        (
            "code_challenge_methods_supported",
            json!(["plain"]),
            "LOGIN_PKCE_UNSUPPORTED",
        ),
    ];
    for (key, value, error) in cases {
        let mock = Mock::new();
        mock.set(|gateway| gateway.metadata[key] = value);
        let cli = Cli::new();
        let args = [
            "login",
            "--server",
            &mock.url,
            "--no-open",
            "--timeout-secs",
            "5",
        ];
        assert_eq!(cli.run(&args, 1)["error"], error, "{key}");
        assert_eq!(mock.lines(), [METADATA]);
        assert!(!cli.credentials_path().exists());
    }
    for (status, error) in [
        (404, "LOGIN_NOT_SUPPORTED"),
        (302, "HTTP_302"),
        (500, "HTTP_500"),
    ] {
        let mock = Mock::new();
        mock.set(|gateway| gateway.metadata_status = status);
        let args = [
            "login",
            "--server",
            &mock.url,
            "--no-open",
            "--timeout-secs",
            "5",
        ];
        assert_eq!(Cli::new().run(&args, 1)["error"], error);
    }
    let args = [
        "login",
        "--server",
        "http://gearup.kr",
        "--no-open",
        "--timeout-secs",
        "5",
    ];
    assert_eq!(Cli::new().run(&args, 1)["error"], "UNSAFE_URL");
}

#[test]
fn a_refused_exchange_is_shown_in_the_browser_too() {
    let fine = json!({"access_token":"access-secret-1","token_type":"Bearer","expires_in":3600});
    let with = |key: &str, value: Value| {
        let mut reply = fine.clone();
        reply[key] = value;
        reply
    };
    for (status, reply, error, oauth) in [
        (
            400,
            json!({"error":"invalid_grant"}),
            "LOGIN_EXCHANGE_FAILED",
            json!("invalid_grant"),
        ),
        // Whatever else the server says is not repeated.
        (
            400,
            json!({"error":"access-secret-1"}),
            "LOGIN_EXCHANGE_FAILED",
            Value::Null,
        ),
        (200, json!({}), "LOGIN_EXCHANGE_FAILED", Value::Null),
        (
            200,
            with("token_type", json!("mac")),
            "LOGIN_EXCHANGE_FAILED",
            Value::Null,
        ),
        (
            200,
            with("access_token", json!("a\r\nb")),
            "LOGIN_EXCHANGE_FAILED",
            Value::Null,
        ),
        (503, json!({}), "HTTP_503", Value::Null),
    ] {
        let mock = Mock::new();
        mock.set(|gateway| gateway.token_fault = Some((status, reply)));
        let cli = Cli::new();
        let login = cli.login(&mock, &[]);
        let state = login.asked()["state"].clone();
        let page = login.visit(&[("code", CODE), ("state", &state)]);
        assert!(page.starts_with("HTTP/1.1 502"), "{page}");
        assert!(!page.contains(DONE));
        let value = login.finish(1);
        assert_eq!(value["error"], error);
        assert_eq!(value["oauthError"], oauth);
        assert_eq!(mock.lines(), [METADATA, TOKEN]);
        assert!(!cli.credentials_path().exists());
    }
}

#[test]
fn login_gives_up_after_the_timeout() {
    let mock = Mock::new();
    let cli = Cli::new();
    for stray in [false, true] {
        let login = cli.login(&mock, &["--timeout-secs", "2"]);
        if stray {
            let page = login.visit(&[("code", CODE), ("state", "stray")]);
            assert!(page.starts_with("HTTP/1.1 400"), "{page}");
        }
        assert_eq!(login.finish(1)["error"], "LOGIN_TIMEOUT");
        assert!(!cli.credentials_path().exists());
    }
}

#[test]
fn an_expiring_token_is_renewed_before_the_request() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for expires in [EXPIRED, now + 30] {
        let mock = Mock::new();
        let cli = Cli::new();
        cli.signed_in(&mock);
        cli.edit_credentials("expiresAtEpochSecs", json!(expires));
        assert_eq!(taxonomy(&cli, 0)["ok"], true);
        assert_eq!(mock.lines(), [TOKEN, CALL]);
        assert!(!mock.sent("access-secret-1"), "the old token is not sent");
        let saved = cli.credentials();
        assert_eq!(saved["accessToken"], "access-secret-2");
        assert_eq!(saved["refreshToken"], "refresh-secret-2");
        assert!(saved["expiresAtEpochSecs"].as_u64().unwrap() > now + 3000);
        assert_private(&cli);
        // The new token is used from here on.
        assert_eq!(taxonomy(&cli, 0)["ok"], true);
        assert_eq!(mock.count(TOKEN), 1);
    }
}

#[test]
fn a_401_renews_once_and_repeats_the_request() {
    for rotates in [true, false] {
        let mock = Mock::new();
        let cli = Cli::new();
        cli.signed_in(&mock);
        mock.set(|gateway| gateway.rotates = rotates);
        cli.edit_credentials("accessToken", json!("stale-secret-0"));
        assert_eq!(taxonomy(&cli, 0)["ok"], true);
        assert_eq!(mock.lines(), [CALL, TOKEN, CALL]);
        let saved = cli.credentials();
        assert_eq!(saved["accessToken"], "access-secret-2");
        // Without a new refresh token the old one stays.
        let refresh = if rotates {
            "refresh-secret-2"
        } else {
            "refresh-secret-1"
        };
        assert_eq!(saved["refreshToken"], refresh);
        {
            let gateway = mock.gateway.lock().unwrap();
            assert_eq!(gateway.log[0].body, gateway.log[2].body);
        }
        // Every kind of request goes the same way.
        for (args, lines) in [
            (vec!["whoami"], vec![WHOAMI, TOKEN, WHOAMI]),
            // The requests that follow already use the renewed token.
            (
                vec!["sync", "--server", &mock.url],
                vec![WHOAMI, TOKEN, WHOAMI, MANIFEST],
            ),
        ] {
            if !rotates {
                break;
            }
            mock.forget();
            cli.edit_credentials("accessToken", json!("stale-secret-0"));
            cli.run(&args, 0);
            assert_eq!(mock.lines(), lines);
        }
    }
}

#[test]
fn a_login_that_cannot_be_renewed_ends_without_a_loop() {
    // The refresh token is refused, before and after a request.
    for (key, value, lines) in [
        ("expiresAtEpochSecs", json!(EXPIRED), vec![TOKEN]),
        ("accessToken", json!("stale-secret-0"), vec![CALL, TOKEN]),
    ] {
        let mock = Mock::new();
        let cli = Cli::new();
        cli.signed_in(&mock);
        cli.edit_credentials("refreshToken", json!("stale-secret-0"));
        cli.edit_credentials(key, value);
        let error = taxonomy(&cli, 1);
        assert_eq!(error["error"], "LOGIN_REQUIRED");
        assert_eq!(error["oauthError"], "invalid_grant");
        assert!(error["detail"].as_str().unwrap().contains("gearup login"));
        assert_eq!(mock.lines(), lines);
    }
    // There is no refresh token.
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    cli.edit_credentials("refreshToken", Value::Null);
    cli.edit_credentials("accessToken", json!("stale-secret-0"));
    assert_eq!(taxonomy(&cli, 1)["error"], "LOGIN_REQUIRED");
    assert_eq!(mock.lines(), [CALL]);

    // The renewed token is refused as well.
    for (expires, lines) in [
        (EXPIRED, vec![TOKEN, CALL]),
        (u64::MAX, vec![CALL, TOKEN, CALL]),
    ] {
        let mock = Mock::new();
        let cli = Cli::new();
        cli.signed_in(&mock);
        cli.edit_credentials("expiresAtEpochSecs", json!(expires));
        mock.set(|gateway| gateway.locked_out = true);
        assert_eq!(taxonomy(&cli, 1)["error"], "LOGIN_REQUIRED");
        assert_eq!(mock.lines(), lines);
    }
}

/// Guard of R1-C4. A stored login that the gateway turns down for good is a fault, also if the
/// answer has the code for a method that does not exist. It is neither an empty list nor the fault
/// of the request.
#[test]
fn a_list_refused_after_a_renewal_keeps_the_answer_of_the_gateway() {
    type Change = fn(&Cli, &Mock);
    let cases: [(Change, &[&str], bool); 4] = [
        (
            |cli, mock| {
                cli.edit_credentials("expiresAtEpochSecs", json!(u64::MAX));
                mock.set(|gateway| gateway.locked_out = true);
            },
            &[CALL, TOKEN, CALL],
            true,
        ),
        (
            |cli, mock| {
                cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
                mock.set(|gateway| gateway.locked_out = true);
            },
            &[TOKEN, CALL],
            true,
        ),
        (
            |cli, mock| {
                cli.edit_credentials("refreshToken", Value::Null);
                mock.set(|gateway| gateway.locked_out = true);
            },
            &[CALL],
            true,
        ),
        // The last word is that of the token endpoint.
        (
            |_, mock| {
                mock.set(|gateway| (gateway.locked_out, gateway.refuses_renewal) = (true, true));
            },
            &[CALL, TOKEN],
            false,
        ),
    ];
    for (change, lines, answered) in cases {
        for code in [-32601, -32001] {
            for method in ["resources/list", "resources/templates/list", "prompts/list"] {
                let mock = Mock::new();
                let cli = Cli::new();
                cli.signed_in(&mock);
                mock.set(|gateway| gateway.refusal = code);
                change(&cli, &mock);
                let reply = cli.requests(&[(method, json!({}))]).remove(0);
                assert_eq!(mock.lines(), lines);
                assert!(reply["result"].is_null(), "{method} {reply}");
                let error = &reply["error"];
                assert_eq!(error["code"], -32603, "{method} {reply}");
                assert_eq!(error["data"]["error"], "LOGIN_REQUIRED");
                let detail = error["data"]["detail"].as_str().unwrap();
                assert!(detail.contains("gearup login"));
                if answered {
                    assert_eq!(error["message"], "LOGIN_REQUIRED");
                    assert_eq!(error["data"]["httpStatus"], 401);
                    let told = &error["data"]["gatewayError"];
                    assert_eq!(told["code"], code);
                    assert_eq!(told["message"], "MCP_UNAUTHENTICATED");
                } else {
                    assert_eq!(error["data"]["oauthError"], "invalid_grant");
                }
                assert!(!reply.to_string().contains("-secret-"));
            }
        }
    }
}

#[test]
fn a_fault_of_the_token_endpoint_does_not_end_the_login() {
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
    mock.set(|gateway| gateway.token_fault = Some((503, json!({}))));
    assert_eq!(taxonomy(&cli, 1)["error"], "HTTP_503");
    assert_eq!(mock.lines(), [TOKEN]);
    mock.set(|gateway| gateway.token_fault = None);
    assert_eq!(taxonomy(&cli, 0)["ok"], true);
}

/// A refresh token works once here, so a second renewal would be refused.
#[test]
fn concurrent_requests_renew_only_once() {
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
    let children: Vec<Child> = (0..4)
        .map(|_| {
            cli.command()
                .args(["taxonomy", "list", "x", "--json"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        assert_eq!(value(&child.wait_with_output().unwrap(), 0)["ok"], true);
    }
    assert_eq!(mock.count(TOKEN), 1);

    // Requests within one MCP server share a thread and must not block each other.
    mock.forget();
    cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
    let call = ("catalog.list_taxonomies", json!({"kind":"x"}));
    for reply in cli.mcp(&[call.clone(), call.clone(), call]) {
        assert_eq!(reply["ok"], true, "{reply}");
    }
    assert_eq!(mock.count(TOKEN), 1);
}

#[test]
fn tokens_only_go_to_the_origin_that_issued_them() {
    let (mock, other) = (Mock::new(), Mock::new());
    let cli = Cli::new();
    cli.signed_in(&mock);
    let localhost = mock.url.replace("127.0.0.1", "localhost");
    for server in [&other.url, &localhost] {
        for args in [
            vec!["whoami", "--server", server],
            vec!["sync", "--server", server],
            vec!["sync", "--server", server, "--role", "demand"],
        ] {
            assert_eq!(cli.run(&args, 1)["error"], "MCP_UNAUTHENTICATED");
        }
    }
    // An expired login is not renewed for another server either.
    cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
    cli.run(&["whoami", "--server", &other.url], 1);
    assert_eq!(other.lines().len(), 4);
    for server in [&mock, &other] {
        assert!(!server.sent("authorization:") && !server.sent("-secret-"));
        assert_eq!(server.count(TOKEN), 0);
    }

    // A changed file must not send the refresh token elsewhere.
    let endpoint = format!("{}/api/mcp/oauth/token", other.url);
    cli.edit_credentials("tokenEndpoint", json!(endpoint));
    assert_eq!(taxonomy(&cli, 1)["error"], "INVALID_CREDENTIALS");
    assert_eq!(other.count(TOKEN), 0);
    assert_eq!(mock.count(CALL), 0);
}

#[test]
fn the_environment_token_comes_first() {
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    let with_token = |origin: Option<&str>, args: &[&str]| {
        let mut cmd = cli.command();
        cmd.env("GEARUP_TOKEN", "environment-token").args(args);
        if let Some(origin) = origin {
            cmd.env("GEARUP_TOKEN_ORIGIN", origin);
        }
        finish(&mut cmd, 1)["error"].clone()
    };
    let call = ["taxonomy", "list", "x"];
    // The login did not loosen the rule that the variable needs its own origin.
    assert_eq!(with_token(None, &call), "TOKEN_ORIGIN_REQUIRED");
    assert_eq!(
        with_token(Some("https://gearup.kr"), &call),
        "TOKEN_ORIGIN_MISMATCH"
    );
    assert!(mock.lines().is_empty());
    // A refused variable is reported. The login neither replaces it nor is renewed.
    assert_eq!(with_token(Some(&mock.url), &call), "MCP_UNAUTHENTICATED");
    assert_eq!(mock.lines(), [CALL]);
    assert!(mock.sent("authorization: Bearer environment-token"));
    assert!(!mock.sent("-secret-"));
    let login = [
        "login",
        "--server",
        &mock.url,
        "--no-open",
        "--timeout-secs",
        "5",
    ];
    assert_eq!(with_token(Some(&mock.url), &login), "TOKEN_ENV_CONFLICT");
}

#[test]
fn logout_removes_the_login_and_the_session() {
    let mock = Mock::new();
    let cli = Cli::new();
    let done = json!({"ok":true,"loggedOut":true});
    assert_eq!(cli.run(&["logout"], 0), done);
    assert!(!cli.home().exists(), "nothing is created only to delete it");
    cli.signed_in(&mock);
    assert!(cli.credentials_path().exists() && cli.session_path().exists());
    assert_eq!(cli.run(&["logout"], 0), done);
    assert!(!cli.credentials_path().exists() && !cli.session_path().exists());
    assert_eq!(cli.run(&["logout"], 0), done);
    assert_eq!(taxonomy(&cli, 1)["error"], "SYNC_REQUIRED");
    cli.run(&["whoami", "--server", &mock.url], 1);
    assert!(!mock.sent("authorization:"));

    // A damaged file can still be removed, or replaced by a new login.
    for recover in [false, true] {
        fs::write(cli.credentials_path(), "{").unwrap();
        let error = cli.run(&["whoami", "--server", &mock.url], 1);
        assert_eq!(error["error"], "INVALID_CREDENTIALS");
        if recover {
            cli.signed_in(&mock);
        } else {
            assert_eq!(cli.run(&["logout"], 0), done);
        }
    }
    assert_private(&cli);
}

#[test]
fn a_login_survives_a_role_that_is_still_to_be_chosen() {
    let mock = Mock::new();
    mock.set(|gateway| gateway.roles = json!([demand(), supplier()]));
    let cli = Cli::new();
    let value = cli.login(&mock, &[]).approve(&mock).finish(1);
    assert_eq!(value["ok"], false);
    assert_eq!(value["loggedIn"], true);
    assert_eq!(value["error"], "ROLE_SELECTION_REQUIRED");
    assert_eq!(value["roles"][1]["role"], "supplier");
    assert!(cli.credentials_path().exists() && !cli.session_path().exists());

    // An agent can choose, because the login says which server it belongs to.
    let status = cli.mcp(&[("gearup.switch_context", json!({"role":"supplier"}))]);
    assert_eq!(status[0]["supplier"], "SUP001", "{}", status[0]);

    let cli = Cli::new();
    let login = cli.login(&mock, &["--role", "supplier"]);
    let value = login.approve(&mock).finish(0);
    assert_eq!(value["role"], "supplier");
    assert_eq!(value["scope"]["supplier"], "SUP001");
    let value = cli.login(&mock, &["--role", "admin"]).approve(&mock);
    assert_eq!(value.finish(1)["error"], "ROLE_NOT_AUTHORIZED");
}

#[test]
fn an_mcp_server_signs_in_with_the_stored_login() {
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    fs::remove_file(cli.session_path()).unwrap();
    let status = cli.mcp(&[("gearup.status", json!({}))]);
    assert_eq!(status[0]["company"], "101", "{}", status[0]);
}

#[test]
fn the_credentials_file_has_a_place_of_its_own() {
    let mock = Mock::new();
    let cli = Cli::new();
    let chosen = cli.dir.path().join("private/tokens.json");
    let start = |path: &Path| {
        let mut cmd = cli.command();
        cmd.env("GEARUP_CREDENTIALS_FILE", path).args([
            "login",
            "--server",
            &mock.url,
            "--no-open",
        ]);
        cmd
    };
    let login = Login::start(&mut start(&chosen));
    assert_eq!(login.approve(&mock).finish(0)["ok"], true);
    assert_eq!(json_file(&chosen)["origin"], mock.url);
    assert!(!cli.credentials_path().exists());
    let error = finish(&mut start(&cli.session_path()), 1);
    assert_eq!(error["error"], "CREDENTIALS_PATH_CONFLICT");

    // Without any variable both files are in ~/.gearup.
    let home = cli.dir.path().join("home");
    let mut cmd = cli.command();
    cmd.env_remove("GEARUP_SESSION_FILE")
        .env("HOME", &home)
        .args(["login", "--server", &mock.url, "--no-open"]);
    Login::start(&mut cmd).approve(&mock).finish(0);
    assert!(home.join(".gearup/credentials.json").exists());
    assert!(home.join(".gearup/session.json").exists());
}

#[cfg(unix)]
#[test]
fn the_folder_of_the_credentials_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let set = |path: &Path, mode| {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let mock = Mock::new();
    let cli = Cli::new();
    let login = |dir: &Path| {
        let mut cmd = cli.command();
        cmd.env("GEARUP_CREDENTIALS_FILE", dir.join("credentials.json"))
            .args(["login", "--server", &mock.url, "--no-open"]);
        cmd
    };
    // GearUp's own folder is tightened. A folder with other uses is left alone.
    for (name, before, after) in [(".gearup", 0o755, 0o700), ("shared", 0o755, 0o755)] {
        let dir = cli.dir.path().join(name);
        set(&dir, before);
        Login::start(&mut login(&dir)).approve(&mock).finish(0);
        assert_eq!(mode(&dir), after, "{name}");
        assert_eq!(mode(&dir.join("credentials.json")), 0o600);
    }
    mock.forget();
    let dir = cli.dir.path().join("open");
    set(&dir, 0o777);
    let error = finish(&mut login(&dir), 1);
    assert_eq!(error["error"], "CREDENTIALS_DIRECTORY_UNSAFE");
    assert!(mock.lines().is_empty());
}

/// Stands in for the browser launcher, so no real browser opens.
#[cfg(unix)]
#[test]
fn login_opens_the_browser_unless_told_not_to() {
    use std::os::unix::fs::PermissionsExt;

    for code in [0, 3] {
        let mock = Mock::new();
        let cli = Cli::new();
        let bin = cli.dir.path().join("bin");
        let log = cli.dir.path().join("opened");
        fs::create_dir(&bin).unwrap();
        for name in ["open", "xdg-open"] {
            let script =
                format!("#!/bin/sh\nprintf '%s\\n' \"$#\" \"$@\" > \"$OPENED\"\nexit {code}\n");
            fs::write(bin.join(name), script).unwrap();
            fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut cmd = cli.command();
        cmd.env("PATH", &bin)
            .env("OPENED", &log)
            .args(["login", "--server", &mock.url]);
        let login = Login::start(&mut cmd);
        let address = login.address.to_string();
        // A launcher that fails leaves the printed address, so the login still works.
        assert_eq!(login.approve(&mock).finish(0)["loggedIn"], true);
        assert_eq!(fs::read_to_string(&log).unwrap(), format!("1\n{address}\n"));
    }
}

/// Guard of V421CLI-C1. Another account signs in over an existing session and still has to choose
/// a role, so nothing that was selected or listed for the first account may stay.
#[test]
fn another_account_never_inherits_the_previous_selection() {
    let other_account = || {
        let mut company = demand();
        company["activeScopeId"] = json!("202");
        company["companies"][0]["tenantId"] = json!("202");
        json!([company, supplier()])
    };
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    assert_eq!(cli.run(&["status"], 0)["company"], "101");
    mock.set(|gateway| gateway.roles = other_account());
    let value = cli.login(&mock, &[]).approve(&mock).finish(1);
    assert_eq!(value["error"], "ROLE_SELECTION_REQUIRED");
    assert_eq!(value["loggedIn"], true);
    assert!(!cli.session_path().exists());
    let status = cli.run(&["status"], 0);
    for key in [
        "role",
        "server",
        "company",
        "demandAccess",
        "manifestSha256",
        "availableContext",
    ] {
        assert_eq!(status[key], Value::Null, "{key}");
    }
    assert_eq!(cli.run(&["whoami"], 0)["active"], Value::Null);
    mock.forget();
    assert_eq!(taxonomy(&cli, 1)["error"], "SYNC_REQUIRED");
    assert_eq!(mock.count(CALL), 0);
    cli.run(&["switch", "--role", "demand"], 0);
    assert_eq!(cli.run(&["status"], 0)["company"], "202");
    assert!(!mock.sent("101"), "the old company is never sent");

    // The pin of GEARUP_TOKEN does not belong to either account, so it stays and still binds.
    let cli = Cli::new();
    let with_token = |mock: &Mock, origin: bool, server: &str, code| {
        let token = format!("access-secret-{}", mock.gateway.lock().unwrap().issued);
        let mut cmd = cli.command();
        cmd.env("GEARUP_TOKEN", token)
            .args(["sync", "--server", server, "--role", "demand"]);
        if origin {
            cmd.env("GEARUP_TOKEN_ORIGIN", server);
        }
        finish(&mut cmd, code)
    };
    with_token(&mock, true, &mock.url, 0);
    assert_eq!(json_file(&cli.session_path())["tokenOrigin"], mock.url);
    cli.login(&mock, &[]).approve(&mock).finish(1);
    assert_eq!(
        json_file(&cli.session_path()),
        json!({"tokenOrigin":mock.url})
    );
    assert_eq!(cli.run(&["status"], 0)["role"], Value::Null);
    let elsewhere = Mock::new();
    let error = with_token(&mock, false, &elsewhere.url, 1);
    assert_eq!(error["error"], "TOKEN_ORIGIN_MISMATCH");
    assert!(elsewhere.lines().is_empty());
    with_token(&mock, false, &mock.url, 0);
    assert_eq!(json_file(&cli.session_path())["tokenOrigin"], mock.url);
}

/// What a login of another account does to the files while a command waits for an answer.
fn another_account_signs_in(cli: &Cli) -> Act {
    let (session, credentials) = (cli.session_path(), cli.credentials_path());
    Box::new(move || {
        let _ = fs::remove_file(session);
        let mut saved = json_file(&credentials);
        saved["loginId"] = json!("another-login");
        saved["accessToken"] = json!(OTHER_TOKEN);
        fs::write(&credentials, saved.to_string()).unwrap();
    })
}

/// Guard of V421CLI-C1: a command that is under way while another account signs in. Every request it
/// still sends carries the token it started with. The gateway would accept the other one, so only
/// the headers show a mix, and nothing that the first account was told is saved for the second.
#[test]
fn a_login_during_a_command_does_not_mix_two_accounts() {
    let switch_company = json!([{"role":"demand","id":"demand.company.switch","domain":"company",
        "title":"Switch","description":"Switch","companySwitchRequired":false,
        "delegatedWorkspaceRequired":false,"mutationRisk":"low","byoAgentPhase":"context_fetch",
        "editorKind":null,"interactiveOp":null,"apiRoute":"POST /api/mcp/demand/company",
        "binding":"gateway_contract","localEngineCapability":null,
        "inputSchema":{"type":"object"},"outputSchema":{"type":"object"}}]);
    let run_switch = [
        "actions",
        "run",
        "demand.company.switch",
        "--input-json",
        "{}",
    ];
    // The command, whether it starts with a session, when the other account signs in, every request
    // that is sent, and how the command ends.
    type Case<'a> = (&'a [&'a str], bool, &'static str, &'a [&'a str], &'a str);
    let cases: [Case; 9] = [
        (
            &["sync"],
            false,
            WHOAMI,
            &[WHOAMI, MANIFEST],
            "SESSION_CHANGED",
        ),
        (
            &["sync"],
            false,
            MANIFEST,
            &[WHOAMI, MANIFEST],
            "SESSION_CHANGED",
        ),
        (
            &["sync"],
            true,
            WHOAMI,
            &[WHOAMI, MANIFEST],
            "SESSION_CHANGED",
        ),
        (
            &["sync", "--role", "demand"],
            true,
            MANIFEST,
            &[MANIFEST, WHOAMI],
            "SESSION_CHANGED",
        ),
        (
            &["switch", "--company", "101"],
            true,
            WHOAMI,
            &[WHOAMI, MANIFEST],
            "SESSION_CHANGED",
        ),
        (
            &run_switch,
            true,
            CALL,
            &[CALL, MANIFEST, WHOAMI],
            "SESSION_CHANGED",
        ),
        (
            &run_switch,
            true,
            MANIFEST,
            &[CALL, MANIFEST, WHOAMI],
            "SESSION_CHANGED",
        ),
        (
            &["remote", "download"],
            true,
            REMOTE_INFO,
            &[REMOTE_INFO, RELEASE],
            "HTTP_404",
        ),
        (
            &["watch", "--max-reconnects", "1"],
            true,
            WATCH,
            &[WATCH, WATCH],
            "SSE_CLOSED",
        ),
    ];
    for (args, synced, at, lines, error) in cases {
        let mock = Mock::new();
        mock.set(|gateway| gateway.actions = switch_company.clone());
        let cli = Cli::new();
        cli.signed_in(&mock);
        if !synced {
            fs::remove_file(cli.session_path()).unwrap();
        }
        let act = another_account_signs_in(&cli);
        mock.set(|gateway| gateway.meanwhile = Some((at, act)));
        assert_eq!(cli.run(args, 1)["error"], error, "{args:?} at {at}");
        assert!(!cli.session_path().exists(), "{args:?} at {at}");
        assert_eq!(mock.lines(), lines, "{args:?} at {at}");
        let gateway = mock.gateway.lock().unwrap();
        for request in &gateway.log {
            let Request { line, headers, .. } = request;
            assert!(!headers.contains(OTHER_TOKEN), "{args:?} at {at}: {line}");
            assert!(request.bears("access-secret-1"), "{args:?} at {at}: {line}");
        }
        // The manifest and the action are asked for with the company of the first account.
        for request in gateway
            .log
            .iter()
            .filter(|r| [MANIFEST, CALL].contains(&&*r.line))
        {
            let company = "x-gearup-active-tenant: 101\r\n";
            assert!(request.headers.contains(company), "{}", request.headers);
        }
    }
    // A request for the first account's company is not repeated with the second one's token.
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    cli.edit_credentials("accessToken", json!("stale-secret-0"));
    let act = another_account_signs_in(&cli);
    mock.set(|gateway| gateway.meanwhile = Some((CALL, act)));
    assert_eq!(taxonomy(&cli, 1)["error"], "SESSION_CHANGED");
    assert_eq!(mock.lines(), [CALL]);
    assert!(!mock.sent(OTHER_TOKEN));
}

/// An action without a scope of its own, so that a sync has a reason to look the company up.
fn any_action() -> Value {
    json!([{"role":"demand","id":"demand.note.list","domain":"note","title":"List",
        "description":"List","companySwitchRequired":false,"delegatedWorkspaceRequired":false,
        "mutationRisk":"read","byoAgentPhase":"context_fetch","editorKind":null,
        "interactiveOp":null,"apiRoute":"GET /api/mcp/demand/notes","binding":"gateway_contract",
        "localEngineCapability":null,"inputSchema":{"type":"object"},
        "outputSchema":{"type":"object"}}])
}

/// Guard of V421CLI-C1: several session files share one login, and a sign-in only replaces the one
/// it runs with. The others were made for the account before and have to count as no session.
#[test]
fn a_sibling_session_never_outlives_its_login() {
    let mock = Mock::new();
    mock.set(|gateway| gateway.actions = any_action());
    let cli = Cli::new();
    cli.signed_in(&mock);
    let sibling = cli.sibling();
    assert_eq!(
        sibling.run(&["sync", "--role", "demand"], 0)["company"],
        "101"
    );
    let first_login = cli.credentials()["loginId"].clone();
    for saved in [&cli, &sibling] {
        assert_eq!(json_file(&saved.session_path())["loginId"], first_login);
    }
    // New tokens for the same login change nothing.
    cli.edit_credentials("expiresAtEpochSecs", json!(EXPIRED));
    sibling.run(&["whoami"], 0);
    assert_eq!(mock.count(TOKEN), 1);
    assert_eq!(cli.credentials()["loginId"], first_login);
    assert_eq!(sibling.run(&["status"], 0)["company"], "101");

    let old = fs::read(sibling.session_path()).unwrap();
    mock.set(|gateway| {
        gateway.roles[0]["activeScopeId"] = json!("202");
        gateway.roles[0]["companies"][0]["tenantId"] = json!("202");
    });
    cli.signed_in(&mock);
    let login = cli.credentials()["loginId"].clone();
    assert_ne!(login, first_login);
    let manifest_file = cli.dir.path().join("manifest.json");
    fs::write(
        &manifest_file,
        manifest("demand", &any_action()).to_string(),
    )
    .unwrap();
    let import = [
        "sync",
        "--role",
        "demand",
        "--manifest-file",
        manifest_file.to_str().unwrap(),
    ];

    // The command, how it ends, and the company that is active after it.
    type Case<'a> = (&'a [&'a str], Value, Value);
    let (none, other) = (Value::Null, json!("202"));
    let cases: [Case; 9] = [
        (&["status"], none.clone(), none.clone()),
        (&["whoami"], none.clone(), none.clone()),
        (
            &["taxonomy", "list", "x"],
            json!("SYNC_REQUIRED"),
            none.clone(),
        ),
        (&["watch"], json!("SYNC_REQUIRED"), none.clone()),
        (&import, none.clone(), none.clone()),
        (&["sync", "--role", "demand"], none.clone(), other.clone()),
        (&["sync"], none.clone(), other.clone()),
        (&["switch", "--role", "demand"], none.clone(), other.clone()),
        (&["remote", "info"], none.clone(), other.clone()),
    ];
    let never_mixed = |what: &str| {
        let gateway = mock.gateway.lock().unwrap();
        for request in &gateway.log {
            let headers = &request.headers;
            assert!(!headers.contains("x-gearup-active-tenant: 101"), "{what}");
            assert!(!headers.contains("gearup_active_tenant=101"), "{what}");
        }
    };
    for (args, error, company) in cases {
        fs::write(sibling.session_path(), &old).unwrap();
        mock.forget();
        let value = sibling.run(args, i32::from(!error.is_null()));
        assert_eq!(value["error"], error, "{args:?}");
        assert!(value["active"].is_null(), "{args:?}");
        never_mixed(&format!("{args:?}"));
        assert_eq!(sibling.run(&["status"], 0)["company"], company, "{args:?}");
        if !company.is_null() {
            assert_eq!(json_file(&sibling.session_path())["loginId"], login);
        }
    }
    // An agent gets a session of the new login. A server that is pinned to a role has to be synced.
    fs::write(sibling.session_path(), &old).unwrap();
    mock.forget();
    let status = sibling.mcp(&[("gearup.status", json!({}))]);
    assert_eq!(status[0]["company"], "202", "{}", status[0]);
    never_mixed("gearup.status");

    // After a logout there is no login that the session could belong to.
    cli.run(&["logout"], 0);
    assert_eq!(sibling.run(&["status"], 0)["company"], Value::Null);
}

/// Part of V421CLI-C1. A session of GEARUP_TOKEN belongs to no login, so a login never uses its
/// company. The origin it is pinned to still binds the variable.
#[test]
fn a_session_of_the_environment_token_is_not_used_by_a_login() {
    let mock = Mock::new();
    mock.set(|gateway| gateway.actions = any_action());
    let cli = Cli::new();
    cli.signed_in(&mock);
    let sibling = cli.sibling();
    let with_token = |args: &[&str], origin: Option<&str>, code| {
        let mut cmd = sibling.command();
        cmd.env("GEARUP_TOKEN", "access-secret-1").args(args);
        if let Some(origin) = origin {
            cmd.env("GEARUP_TOKEN_ORIGIN", origin);
        }
        finish(&mut cmd, code)
    };
    let sync = ["sync", "--server", &mock.url, "--role", "demand"];
    with_token(&sync, Some(&mock.url), 0);
    assert!(json_file(&sibling.session_path())["loginId"].is_null());
    assert_eq!(with_token(&["status"], None, 0)["company"], "101");
    assert_eq!(sibling.run(&["status"], 0)["company"], Value::Null);
    mock.forget();
    assert_eq!(taxonomy(&sibling, 1)["error"], "SYNC_REQUIRED");
    assert!(mock.lines().is_empty());

    sibling.run(&["sync", "--role", "demand"], 0);
    let saved = json_file(&sibling.session_path());
    assert_eq!(saved["tokenOrigin"], mock.url);
    assert_eq!(saved["loginId"], cli.credentials()["loginId"]);
    // Another sign-in leaves the pin in this file too.
    cli.signed_in(&mock);
    let elsewhere = Mock::new();
    let sync = ["sync", "--server", &elsewhere.url, "--role", "demand"];
    let error = with_token(&sync, None, 1);
    assert_eq!(error["error"], "TOKEN_ORIGIN_MISMATCH");
    assert!(elsewhere.lines().is_empty());
}

/// Guard of V421CLI-C1: another account signs in, with a session of its own, while the first use of
/// a command or an agent is still signing in. The command belongs to the login it started with, so
/// it neither goes on as the other account nor touches its files.
#[test]
fn a_first_use_never_adopts_another_login() {
    /// Puts `session` and a changed login in place, as the sign-in of another process does.
    fn replaces(cli: &Cli, session: &Value, login: Value) -> Act {
        let (path, credentials) = (cli.session_path(), cli.credentials_path());
        let mut session = session.clone();
        session["loginId"] = login["loginId"].clone();
        Box::new(move || {
            fs::write(&credentials, login.to_string()).unwrap();
            fs::write(&path, session.to_string()).unwrap();
        })
    }
    type Use = (&'static str, fn(&Cli) -> Value);
    let uses: [Use; 4] = [
        ("remote info", |cli| {
            let out = cli.command().args(["remote", "info", "--json"]).output();
            serde_json::from_slice(&out.unwrap().stdout).unwrap()
        }),
        ("gearup.status", |cli| {
            let status = cli.mcp(&[("gearup.status", json!({}))]).remove(0);
            assert!(status["company"].is_null() && status["role"].is_null());
            status["syncError"].clone()
        }),
        ("gearup.discover_actions", |cli| {
            cli.mcp(&[("gearup.discover_actions", json!({}))]).remove(0)
        }),
        ("gearup.sync", |cli| {
            cli.mcp(&[("gearup.sync", json!({}))]).remove(0)
        }),
    ];
    // When the other login arrives, whether the first token is still good, and the requests.
    let times: [(&str, bool, &[&str]); 3] = [
        (WHOAMI, true, &[WHOAMI, MANIFEST]),
        (MANIFEST, true, &[WHOAMI, MANIFEST]),
        (WHOAMI, false, &[WHOAMI]),
    ];
    for (what, first_use) in uses {
        for (at, valid, lines) in times {
            let mock = Mock::new();
            let cli = Cli::new();
            cli.signed_in(&mock);
            let mut session = json_file(&cli.session_path());
            session["scope"]["company"] = json!("202");
            fs::remove_file(cli.session_path()).unwrap();
            if !valid {
                cli.edit_credentials("accessToken", json!("stale-secret-0"));
            }
            let mut login = cli.credentials();
            login["loginId"] = json!("another-login");
            login["accessToken"] = json!(OTHER_TOKEN);
            let act = replaces(&cli, &session, login.clone());
            mock.set(|gateway| gateway.meanwhile = Some((at, act)));

            let value = first_use(&cli);
            assert_eq!(value["error"], "LOGIN_CHANGED", "{what} at {at}: {value}");
            assert_eq!(mock.lines(), lines, "{what} at {at}");
            assert!(!mock.sent(OTHER_TOKEN), "{what} at {at}");
            assert_eq!(cli.credentials(), login);
            let kept = json_file(&cli.session_path());
            assert_eq!(kept["loginId"], "another-login");
            assert_eq!(kept["scope"]["company"], "202");
        }
        // A session that another process made with the same login is used.
        let mock = Mock::new();
        let cli = Cli::new();
        cli.signed_in(&mock);
        let session = json_file(&cli.session_path());
        fs::remove_file(cli.session_path()).unwrap();
        let act = replaces(&cli, &session, cli.credentials());
        mock.set(|gateway| gateway.meanwhile = Some((WHOAMI, act)));
        if what == "gearup.status" {
            let status = cli.mcp(&[(what, json!({}))]);
            assert_eq!(status[0]["company"], "101", "{}", status[0]);
        } else {
            assert_eq!(first_use(&cli)["error"], Value::Null, "{what}");
        }
    }
}

/// Part of V421CLI-C1: another login right after the tokens of this one are stored. The sync that
/// follows is still for the account that signed in here.
#[test]
fn a_login_syncs_its_own_account_only() {
    let mock = Mock::new();
    let cli = Cli::new();
    let login = cli.login(&mock, &[]);
    // A request that is never finished keeps the callback server, and so the command, waiting.
    let port = Url::parse(&login.asked()["redirect_uri"]).unwrap().port();
    let mut unfinished = TcpStream::connect(("127.0.0.1", port.unwrap())).unwrap();
    write!(unfinished, "GET /callback HTTP/1.1\r\nHost:").unwrap();
    let login = login.approve(&mock);
    another_account_signs_in(&cli)();
    let value = login.finish(1);
    assert_eq!(value["error"], "SESSION_CHANGED");
    assert_eq!(mock.lines(), [METADATA, TOKEN, WHOAMI, MANIFEST]);
    assert!(!mock.sent(OTHER_TOKEN));
    assert!(!cli.session_path().exists());
    assert_eq!(cli.credentials()["loginId"], "another-login");
}

/// The narrower access a user set is no leftover of an account: signing in again keeps it on a
/// company that the account still has, in every session file.
#[test]
fn signing_in_again_keeps_the_access_cap() {
    let mock = Mock::new();
    let cli = Cli::new();
    cli.signed_in(&mock);
    let capped = [
        "sync",
        "--server",
        &mock.url,
        "--role",
        "demand",
        "--demand-access",
        "delegate",
    ];
    mock.set(|gateway| gateway.actions = any_action());
    let sibling = cli.sibling();
    cli.run(&capped, 0);
    sibling.run(&capped, 0);
    cli.signed_in(&mock);
    assert_eq!(cli.run(&["status"], 0)["demandAccess"], "delegate");
    let old = fs::read(sibling.session_path()).unwrap();
    for sync in [&["sync", "--role", "demand"][..], &["sync"]] {
        fs::write(sibling.session_path(), &old).unwrap();
        let value = sibling.run(sync, 0);
        assert_eq!(value["company"], "101", "{sync:?}");
        assert_eq!(value["demandAccess"], "delegate", "{sync:?}");
    }
}

/// Guard of V421CLI-C2. Only an answer with the state of this login may say that it was refused.
#[test]
fn a_refusal_counts_only_with_the_state_of_the_login() {
    let wrong = "A".repeat(43);
    for (code, oauth) in [
        ("access_denied", json!("access_denied")),
        ("<script>x</script>", Value::Null),
    ] {
        let mock = Mock::new();
        let cli = Cli::new();
        let login = cli.login(&mock, &[]);
        let asked = login.asked();
        for (state, denied) in [
            (None, false),
            (Some(""), false),
            (Some(wrong.as_str()), false),
            (Some(asked["state"].as_str()), true),
        ] {
            let mut query = vec![("error", code)];
            query.extend(state.map(|state| ("state", state)));
            let page = login.visit(&query);
            assert!(page.starts_with("HTTP/1.1 400"), "{page}");
            assert!(!page.contains("<script>") && !page.contains(DONE), "{page}");
            assert_eq!(page.contains("취소"), denied, "{state:?}: {page}");
        }
        let value = login.finish(1);
        assert_eq!(value["error"], "LOGIN_DENIED");
        assert_eq!(value["oauthError"], oauth);
        assert!(!value.to_string().contains("script"));
        assert_eq!(mock.lines(), [METADATA], "no code may be exchanged");
        assert!(!cli.credentials_path().exists());
    }
}

/// Guard of V421CLI-C3. A login that the server turns down is not active. One that only lacks a
/// choice, or whose sync fails for another reason, is.
#[test]
fn only_an_accepted_login_is_reported_as_logged_in() {
    type Change = fn(&mut Gateway);
    let cases: [(Change, &str, Value, bool, &[&str]); 4] = [
        (
            |gateway| (gateway.locked_out, gateway.refuses_renewal) = (true, true),
            "LOGIN_REQUIRED",
            json!("invalid_grant"),
            false,
            &[METADATA, TOKEN, WHOAMI, TOKEN],
        ),
        (
            |gateway| gateway.locked_out = true,
            "LOGIN_REQUIRED",
            Value::Null,
            false,
            &[METADATA, TOKEN, WHOAMI, TOKEN, WHOAMI],
        ),
        (
            |gateway| gateway.roles = json!([demand(), supplier()]),
            "ROLE_SELECTION_REQUIRED",
            Value::Null,
            true,
            &[METADATA, TOKEN, WHOAMI],
        ),
        (
            |gateway| gateway.roles = json!("unreadable"),
            "INVALID_WHOAMI",
            Value::Null,
            true,
            &[METADATA, TOKEN, WHOAMI],
        ),
    ];
    for (change, error, oauth, logged_in, lines) in cases {
        let mock = Mock::new();
        mock.set(change);
        let cli = Cli::new();
        let value = cli.login(&mock, &[]).approve(&mock).finish(1);
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], error);
        assert_eq!(value["oauthError"], oauth);
        assert_eq!(value["loggedIn"], logged_in, "{error}");
        assert_eq!(mock.lines(), lines);
        assert!(!cli.session_path().exists());
    }
}

/// Guard of V421CLI-C4. The stored login knows the whole address of its server, so leaving out
/// --server asks the same routes as naming it.
#[test]
fn the_stored_login_keeps_the_path_of_its_server() {
    let mock = Mock::under("/base");
    mock.set(|gateway| gateway.roles = json!([demand(), supplier()]));
    let cli = Cli::new();
    let value = cli.login(&mock, &[]).approve(&mock).finish(1);
    assert_eq!(value["error"], "ROLE_SELECTION_REQUIRED");
    let saved = cli.credentials();
    assert_eq!(saved["server"], mock.url);
    assert_eq!(
        format!("{}/base", saved["origin"].as_str().unwrap()),
        mock.url
    );

    let server = ["--server", mock.url.as_str()];
    for command in [&["whoami"][..], &["sync", "--role", "supplier"]] {
        let [named, omitted] = [&server[..], &[]].map(|server| {
            let _ = fs::remove_file(cli.session_path());
            mock.forget();
            let value = cli.run(&[command, server].concat(), 0);
            (value, mock.lines())
        });
        assert_eq!(named, omitted);
        assert_eq!(omitted.0["server"], mock.url);
        assert!(omitted.1.iter().all(|line| line.contains(" /base/")));
    }
    fs::remove_file(cli.session_path()).unwrap();
    let status = cli.mcp(&[("gearup.switch_context", json!({"role":"supplier"}))]);
    assert_eq!(status[0]["supplier"], "SUP001", "{}", status[0]);

    // The address is no way around the origin that the tokens are bound to.
    fs::remove_file(cli.session_path()).unwrap();
    let other = Mock::under("/base");
    cli.edit_credentials("server", json!(other.url));
    assert_eq!(cli.run(&["whoami"], 1)["error"], "INVALID_CREDENTIALS");
    assert!(other.lines().is_empty());
}

/// Guard of V421CLI-C5. Runs the command that the README gives for ROLE_SELECTION_REQUIRED.
#[test]
fn the_documented_role_recovery_command_runs() {
    let readme = include_str!("../../../README.md");
    let advice = readme
        .lines()
        .find(|line| line.contains("`login` keeps the login and fails"))
        .unwrap();
    let documented = advice
        .split('`')
        .find(|code| code.starts_with("sync "))
        .unwrap();
    assert_eq!(documented, "sync --role <role>");
    let command = documented.replace("<role>", "supplier");

    for base in ["", "/base"] {
        let mock = Mock::under(base);
        mock.set(|gateway| gateway.roles = json!([demand(), supplier()]));
        let cli = Cli::new();
        let value = cli.login(&mock, &[]).approve(&mock).finish(1);
        assert_eq!(value["error"], "ROLE_SELECTION_REQUIRED");
        let value = cli.run(&command.split(' ').collect::<Vec<_>>(), 0);
        assert_eq!(value["role"], "supplier");
        assert_eq!(value["server"], mock.url);
    }
    // Without a login, a session or GEARUP_SERVER there is no server to fall back to.
    let error = Cli::new().run(&["sync", "--role", "supplier"], 1);
    assert_eq!(error["error"], "SERVER_REQUIRED");
}
