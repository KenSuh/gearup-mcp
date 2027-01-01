//! 역할별 GearUp Remote 설치파일 조회·검증 다운로드·실행 안내의 통합 시험.
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tempfile::{TempDir, tempdir};

const INSTALLER: &[u8] = b"MZ\x90\x00 synthetic installer \xff\xfe";
const PORTABLE: &str = "GearUpRemote.exe";
const SETUP: &str = "GearUpRemote.Setup.exe";
const ROLES: [(&str, &str, &str, &str, &str); 4] = [
    ("demand", "host", "portable", PORTABLE, "/remote/launch"),
    ("supplier", "host", "portable", PORTABLE, "/remote/launch"),
    ("supporter", "controller", "setup", SETUP, "/remote/launch"),
    ("admin", "controller", "setup", SETUP, "/admin"),
];

struct Request {
    line: String,
    headers: String,
    body: Value,
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn redirect(location: &str, sha256: Option<&str>) -> Reply {
    let mut headers = vec![("Location", location.to_owned())];
    headers.extend(sha256.map(|s| ("X-GearUp-Release-SHA256", s.to_owned())));
    Reply {
        status: 302,
        headers,
        body: Vec::new(),
    }
}

/// An HTTP server that records every request.
struct Server {
    url: String,
    log: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    fn new(answer: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::<Mutex<Vec<Request>>>::default();
        let seen = log.clone();
        thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    if reader.read_line(&mut headers).unwrap() == 0 {
                        break;
                    }
                }
                let headers = headers.to_lowercase();
                let length = headers
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: ")?.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let line = headers.lines().next().unwrap_or_default();
                let request = Request {
                    line: line.trim_end_matches(" http/1.1").to_owned(),
                    body: serde_json::from_slice(&body).unwrap_or_default(),
                    headers,
                };
                let answer = answer(&request);
                seen.lock().unwrap().push(request);
                let mut head = format!("HTTP/1.1 {} Mock\r\nConnection: close\r\n", answer.status);
                for (name, value) in &answer.headers {
                    head += &format!("{name}: {value}\r\n");
                }
                if answer
                    .headers
                    .iter()
                    .all(|(name, _)| *name != "Content-Length")
                {
                    head += &format!("Content-Length: {}\r\n", answer.body.len());
                }
                let _ = socket.write_all(format!("{head}\r\n").as_bytes());
                let _ = socket.write_all(&answer.body);
            }
        });
        Self { url, log }
    }

    fn count(&self, line: &str) -> usize {
        let line = line.to_lowercase();
        let log = self.log.lock().unwrap();
        log.iter().filter(|r| r.line == line).count()
    }

    fn headers(&self) -> Vec<String> {
        let log = self.log.lock().unwrap();
        log.iter().map(|r| r.headers.clone()).collect()
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn release_path(file: &str) -> String {
    format!("/downloads/remote/win-x64/{file}")
}

/// The gateway's answer for a role, as the shared wire contract defines it.
fn info(role: &str) -> Value {
    let (_, remote_role, kind, file, launch) = *ROLES.iter().find(|r| r.0 == role).unwrap();
    json!({"enabled":true,"available":true,"role":role,"remoteRole":remote_role,"artifactKind":kind,
        "fileName":file,"downloadPath":release_path(file),
        "downloadUrl":format!("https://gearup.kr{}", release_path(file)),"version":"1.2.3",
        "sha256":digest(INSTALLER),"authenticodePublisher":"GearUp Test","launchPath":launch,
        "launchUrl":format!("https://gearup.kr{launch}"),"sessionPath":"/remote/session",
        "sessionUrl":"https://gearup.kr/remote/session","manualConsentRequired":true,
        "nextStep":"gateway step"})
}

fn with(mut info: Value, changes: Value) -> Value {
    for (key, value) in changes.as_object().unwrap() {
        info[key] = value.clone();
    }
    info
}

fn manifest(role: &str, registered: bool) -> String {
    let mut actions = Vec::new();
    if registered {
        actions.push(json!({"role":role,"id":format!("{role}.remote.download_info"),"domain":"remote",
            "title":"Remote","description":"Remote","companySwitchRequired":false,
            "delegatedWorkspaceRequired":false,"mutationRisk":"read","byoAgentPhase":"context_fetch",
            "editorKind":null,"interactiveOp":null,"apiRoute":"GET /api/mcp/remote/download-info",
            "binding":"gateway_contract","localEngineCapability":null,
            "supplierScope":"owner_or_bound_staff","supporterLaneScope":"any_supporter",
            "inputSchema":{"type":"object"},"outputSchema":{"type":"object"}}));
    }
    let mut manifest = json!({"role":role,
        "byoAgentPhases":["context_fetch","agent_local","validate_save"],"actions":actions});
    let sha256 = digest(manifest.to_string().as_bytes());
    manifest["manifestSha256"] = json!(sha256);
    manifest.to_string()
}

/// A gateway for one role. `release` answers the download route.
fn gateway(info: Value, registered: bool, release: impl Fn() -> Reply + Send + 'static) -> Server {
    let role = info["role"].as_str().unwrap().to_owned();
    gateway_for(role, info, registered, release)
}

fn gateway_for(
    role: String,
    info: Value,
    registered: bool,
    release: impl Fn() -> Reply + Send + 'static,
) -> Server {
    Server::new(move |request| {
        let line = request.line.as_str();
        if line == "get /api/mcp/whoami" {
            let own = json!({"tenantId":"101","companyName":"Own","access":"owner"});
            let companies = if role == "demand" {
                vec![own]
            } else {
                Vec::new()
            };
            let who = json!({"sub":"s","defaultRole":role,"roleSelectionRequired":false,
                "roles":[{"role":role,"scopeSelectionRequired":false,"activeScopeId":null,
                    "companies":companies,"suppliers":[],"lanes":[]}]});
            return reply(200, who.to_string());
        }
        if line == format!("get /mcp/{role}/manifest") {
            return reply(200, manifest(&role, registered));
        }
        if line == format!("post /mcp/{role}") {
            let called = &request.body["params"]["arguments"]["actionId"];
            assert_eq!(*called, format!("{role}.remote.download_info"));
            let rpc = json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":info}});
            return reply(200, rpc.to_string());
        }
        if line == format!("get /api/mcp/remote/download-info?role={role}") {
            return reply(200, info.to_string());
        }
        if line.starts_with("get /downloads/remote/win-x64/") {
            return release();
        }
        reply(404, "")
    })
}

/// A storage host that serves `body`, and a gateway for `info` that redirects to it.
fn release(info: Value, body: &'static [u8]) -> (Server, Server) {
    let storage = Server::new(move |_| reply(200, body));
    let target = format!("{}/signed?X-Signature=abc", storage.url);
    let sha256 = info["sha256"].as_str().map(str::to_owned);
    let gateway = gateway(info, true, move || redirect(&target, sha256.as_deref()));
    (gateway, storage)
}

struct Cli {
    dir: TempDir,
    server: String,
}

impl Cli {
    fn new(gateway: &Server) -> Self {
        let cli = Self {
            dir: tempdir().unwrap(),
            server: gateway.url.clone(),
        };
        fs::create_dir(cli.root()).unwrap();
        cli
    }

    fn synced(gateway: &Server, role: &str) -> Self {
        let cli = Self::new(gateway);
        cli.run(&["sync", "--server", &cli.server, "--role", role], 0);
        cli
    }

    /// The GEARUP_FILE_ROOT of MCP servers and the working directory of commands.
    fn root(&self) -> PathBuf {
        self.dir.path().join("root")
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gearup"));
        cmd.current_dir(self.root())
            .env("GEARUP_SESSION_FILE", self.dir.path().join("session.json"))
            .env("GEARUP_TOKEN", "fixture-secret")
            .env("GEARUP_TOKEN_ORIGIN", &self.server)
            .env_remove("GEARUP_SERVER")
            .env_remove("GEARUP_FILE_ROOT");
        cmd
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        finish(self.command().args(args), code)
    }

    /// Calls one tool on an MCP server whose files are confined to `root`.
    fn mcp(&self, root: Option<&Path>, name: &str, args: Value) -> Value {
        let mut cmd = self.command();
        if let Some(root) = root {
            cmd.env("GEARUP_FILE_ROOT", root);
        }
        let mut child = cmd
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut request = |request: Value| -> Value {
            writeln!(input, "{request}").unwrap();
            if request["id"].is_null() {
                return Value::Null;
            }
            serde_json::from_str(&output.next().unwrap().unwrap()).unwrap()
        };
        request(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-03-26","capabilities":{},
            "clientInfo":{"name":"remote","version":"1"}}}),
        );
        request(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        let tools = request(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
        let tools = tools["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == name), "{name}");
        let reply = request(json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":name,"arguments":args}}));
        drop(input);
        assert!(child.wait().unwrap().success());
        reply["result"]["structuredContent"].clone()
    }
}

fn finish(cmd: &mut Command, code: i32) -> Value {
    let out = cmd.arg("--json").output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    let text = [&out.stdout[..], &out.stderr[..]].concat();
    let text = String::from_utf8_lossy(&text);
    assert!(!text.contains("fixture-secret"), "{text}");
    assert!(!text.contains("X-Signature"), "{text}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn each_role_gets_its_own_installer() {
    for (role, remote_role, kind, file, launch) in ROLES {
        let (gateway, storage) = release(info(role), INSTALLER);
        let cli = Cli::synced(&gateway, role);
        let told = cli.run(&["remote", "info"], 0);
        for (key, expected) in [
            ("role", json!(role)),
            ("remoteRole", json!(remote_role)),
            ("artifactKind", json!(kind)),
            ("fileName", json!(file)),
            ("version", json!("1.2.3")),
            ("sha256", json!(digest(INSTALLER))),
            ("authenticodePublisher", json!("GearUp Test")),
            ("manualConsentRequired", json!(true)),
            // URLs belong to the synced server, whatever host the answer named.
            (
                "downloadUrl",
                json!(format!("{}{}", gateway.url, release_path(file))),
            ),
            ("launchUrl", json!(format!("{}{launch}", gateway.url))),
            (
                "sessionUrl",
                json!(format!("{}/remote/session", gateway.url)),
            ),
        ] {
            assert_eq!(told[key], expected, "{role} {key}");
        }
        assert!(storage.headers().is_empty());

        let saved = cli.run(&["remote", "download", "--out-dir", "new/folder"], 0);
        assert_eq!(saved["ok"], true);
        assert_eq!(saved["alreadyVerified"], false);
        let path = cli.root().join("new/folder").join(file);
        assert_eq!(fs::read(&path).unwrap(), INSTALLER);
        assert_eq!(files(path.parent().unwrap()), [file]);
        assert_eq!(gateway.count(&format!("GET {}", release_path(file))), 1);
    }
}

#[test]
fn token_and_cookies_stay_with_the_gateway() {
    // The storage host redirects once more, as release hosts do.
    let last = Server::new(|_| reply(200, INSTALLER));
    let target = format!("{}/asset", last.url);
    let first = Server::new(move |_| redirect(&target, None));
    let target = format!("{}/signed", first.url);
    let gateway = gateway(info("demand"), true, move || redirect(&target, None));
    let cli = Cli::new(&gateway);
    let server = gateway.url.as_str();
    cli.run(
        &[
            "sync",
            "--server",
            server,
            "--role",
            "demand",
            "--company",
            "101",
        ],
        0,
    );
    cli.run(&["remote", "download"], 0);

    // Positive control: the gateway did get the token and the scope cookie.
    let sent = gateway.headers().concat();
    assert!(sent.contains("authorization: bearer fixture-secret"));
    assert!(sent.contains("cookie: gearup_active_tenant=101"));
    for storage in [first, last] {
        let sent = storage.headers();
        assert_eq!(sent.len(), 1);
        for secret in [
            "authorization",
            "cookie",
            "fixture-secret",
            "x-gearup",
            "referer",
        ] {
            assert!(!sent[0].contains(secret), "{}", sent[0]);
        }
    }
}

#[test]
fn a_verified_file_is_not_downloaded_again() {
    let (gateway, storage) = release(info("supporter"), INSTALLER);
    let cli = Cli::synced(&gateway, "supporter");
    let path = cli.root().join(SETUP);
    // An older release is replaced.
    fs::write(&path, "older release").unwrap();
    assert_eq!(
        cli.run(&["remote", "download"], 0)["alreadyVerified"],
        false
    );
    assert_eq!(fs::read(&path).unwrap(), INSTALLER);

    let again = cli.run(&["remote", "download"], 0);
    assert_eq!(storage.headers().len(), 1);
    for (key, expected) in [
        ("ok", json!(true)),
        ("alreadyVerified", json!(true)),
        ("sha256", json!(digest(INSTALLER))),
        ("fileName", json!(SETUP)),
        ("remoteRole", json!("controller")),
        ("launchUrl", json!(format!("{}/remote/launch", gateway.url))),
        ("manualConsentRequired", json!(true)),
    ] {
        assert_eq!(again[key], expected, "{key}");
    }
    let reported = PathBuf::from(again["path"].as_str().unwrap());
    assert!(reported.is_absolute());
    assert_eq!(
        reported.canonicalize().unwrap(),
        path.canonicalize().unwrap()
    );

    let forced = cli.run(&["remote", "download", "--force"], 0);
    assert_eq!(forced["alreadyVerified"], false);
    assert_eq!(storage.headers().len(), 2);
}

#[test]
fn a_digest_mismatch_leaves_nothing_behind() {
    let (gateway, storage) = release(info("demand"), b"tampered");
    let cli = Cli::synced(&gateway, "demand");
    let error = cli.run(&["remote", "download"], 1);
    assert_eq!(error["error"], "REMOTE_SHA256_MISMATCH");
    assert_eq!(storage.headers().len(), 1);
    assert!(files(&cli.root()).is_empty());

    // A file from before stays as it was.
    fs::write(cli.root().join(PORTABLE), "older release").unwrap();
    let error = cli.run(&["remote", "download", "--force"], 1);
    assert_eq!(error["error"], "REMOTE_SHA256_MISMATCH");
    assert_eq!(files(&cli.root()), [PORTABLE]);
    assert_eq!(
        fs::read(cli.root().join(PORTABLE)).unwrap(),
        b"older release"
    );
}

#[test]
fn the_redirect_has_to_announce_the_same_digest() {
    let storage = Server::new(|_| reply(200, INSTALLER));
    for (announced, error) in [
        (digest(b"other"), Some("REMOTE_SHA256_MISMATCH")),
        (digest(INSTALLER).to_uppercase(), None),
    ] {
        let before = storage.headers().len();
        let target = storage.url.clone();
        let gateway = gateway(info("demand"), true, move || {
            redirect(&target, Some(&announced))
        });
        let cli = Cli::synced(&gateway, "demand");
        let result = cli.run(&["remote", "download"], i32::from(error.is_some()));
        assert_eq!(result["error"], json!(error));
        let asked = storage.headers().len() - before;
        assert_eq!(asked, usize::from(error.is_none()));
    }
}

#[test]
fn answers_for_another_role_are_refused() {
    for (role, changes, error) in [
        (
            "demand",
            json!({"fileName":SETUP}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "supplier",
            json!({"fileName":SETUP,"downloadPath":release_path(SETUP)}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "supporter",
            json!({"fileName":PORTABLE}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "admin",
            json!({"remoteRole":"host"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "demand",
            json!({"role":"admin"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "demand",
            json!({"fileName":"../GearUpRemote.exe"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "demand",
            json!({"fileName":null}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "demand",
            json!({"downloadPath":"@storage.example/GearUpRemote.exe"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        // This page refuses a visit that does not come from the app.
        (
            "demand",
            json!({"launchPath":"/remote/host"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "supplier",
            json!({"launchPath":"/remote/host"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "supporter",
            json!({"launchPath":"/admin"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        (
            "admin",
            json!({"launchPath":"/remote/launch"}),
            "REMOTE_ARTIFACT_ROLE_MISMATCH",
        ),
        ("demand", json!({"sha256":"abc"}), "REMOTE_SHA256_INVALID"),
        ("demand", json!({"sha256":null}), "REMOTE_SHA256_INVALID"),
        (
            "demand",
            json!({"sha256":"z".repeat(64)}),
            "REMOTE_SHA256_INVALID",
        ),
        ("demand", json!({"available":"yes"}), "INVALID_REMOTE_INFO"),
    ] {
        let answer = with(info(role), changes.clone());
        let gateway = gateway_for(role.into(), answer, true, || reply(500, ""));
        let cli = Cli::synced(&gateway, role);
        for command in ["info", "download", "launch"] {
            let result = cli.run(&["remote", command], 1);
            assert_eq!(result["error"], error, "{role} {command} {changes}");
        }
        for file in [PORTABLE, SETUP] {
            assert_eq!(gateway.count(&format!("GET {}", release_path(file))), 0);
        }
        assert!(files(&cli.root()).is_empty());
    }
}

#[test]
fn an_unavailable_release_fails_closed() {
    for changes in [
        json!({"available":false,"sha256":null,"version":null,"fileName":null,"downloadPath":null}),
        json!({"enabled":false}),
    ] {
        let (gateway, storage) = release(with(info("demand"), changes), INSTALLER);
        let cli = Cli::synced(&gateway, "demand");
        let told = cli.run(&["remote", "info"], 0);
        assert_eq!(told["fileName"], PORTABLE);
        assert!(told["available"] == false || told["enabled"] == false);
        for command in ["download", "launch"] {
            let error = cli.run(&["remote", command], 1);
            assert_eq!(error["error"], "REMOTE_UNAVAILABLE", "{command}");
        }
        let root = cli.root();
        let error = cli.mcp(Some(&root), "gearup.remote_download", json!({}));
        assert_eq!(error["error"], "REMOTE_UNAVAILABLE");
        assert!(storage.headers().is_empty());
        assert!(files(&root).is_empty());
    }
}

#[test]
fn unsafe_or_broken_redirects_are_refused() {
    let looping = Server::new(|_| redirect("/again", None));
    let huge = Server::new(|_| Reply {
        status: 200,
        headers: vec![("Content-Length", (256 * 1024 * 1024 + 1).to_string())],
        body: Vec::new(),
    });
    let broken = Server::new(|_| Reply {
        status: 200,
        headers: vec![("Content-Length", "1000".into())],
        body: INSTALLER.into(),
    });
    let missing = Server::new(|_| reply(403, "denied"));
    for (target, error) in [
        ("http://storage.example/file".to_owned(), "UNSAFE_URL"),
        ("file:///etc/passwd".into(), "UNSAFE_URL"),
        (
            "https://user:pass@storage.example/file".into(),
            "UNSAFE_URL",
        ),
        (looping.url.clone(), "TOO_MANY_REDIRECTS"),
        (huge.url.clone(), "RESPONSE_TOO_LARGE"),
        (broken.url.clone(), "BODY_READ_FAILED"),
        (missing.url.clone(), "HTTP_403"),
    ] {
        let to = target.clone();
        let gateway = gateway(info("demand"), true, move || redirect(&to, None));
        let cli = Cli::synced(&gateway, "demand");
        let result = cli.run(&["remote", "download"], 1);
        // `file:` has no host, which is refused even earlier.
        let refused = [error, "INVALID_URL"];
        assert!(
            refused.contains(&result["error"].as_str().unwrap()),
            "{target} {result}"
        );
        assert!(files(&cli.root()).is_empty(), "{target}");
    }
    for (answer, error) in [
        (200, "HTTP_200"),
        (404, "HTTP_404"),
        (302, "INVALID_REDIRECT"),
    ] {
        let gateway = gateway(info("demand"), true, move || reply(answer, INSTALLER));
        let cli = Cli::synced(&gateway, "demand");
        assert_eq!(cli.run(&["remote", "download"], 1)["error"], error);
    }
}

#[test]
fn mcp_downloads_stay_beneath_the_file_root() {
    let (gateway, storage) = release(info("supplier"), INSTALLER);
    let cli = Cli::synced(&gateway, "supplier");
    let root = cli.root();
    let outside = cli.dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    #[cfg(unix)]
    for (target, link) in [(&outside, "link"), (&outside.join("new"), "dangling")] {
        std::os::unix::fs::symlink(target, root.join(link)).unwrap();
    }
    let links: &[&str] = if cfg!(unix) {
        &["link", "link/new", "dangling", "dangling/new"]
    } else {
        &[]
    };
    let absolute = [&outside, &outside.join("new")].map(|dir| dir.display().to_string());
    let escapes = absolute
        .iter()
        .map(String::as_str)
        .chain(["..", "../outside", "new/../../outside"])
        .chain(links.iter().copied());
    let before = files(&root);
    for dir in escapes {
        for tool in ["gearup.remote_download", "gearup.remote_launch_guide"] {
            let error = cli.mcp(Some(&root), tool, json!({"outDir":dir}));
            assert_eq!(error["error"], "PATH_OUTSIDE_ROOT", "{tool} {dir}");
        }
    }
    let error = cli.mcp(None, "gearup.remote_download", json!({}));
    assert_eq!(error["error"], "FILE_ROOT_REQUIRED");
    assert!(storage.headers().is_empty());
    assert!(files(&outside).is_empty());
    assert_eq!(files(&root), before);

    let saved = cli.mcp(Some(&root), "gearup.remote_download", json!({}));
    assert_eq!(saved["alreadyVerified"], false, "{saved}");
    let folder = root.join("gearup-remote");
    assert_eq!(fs::read(folder.join(PORTABLE)).unwrap(), INSTALLER);
    assert_eq!(files(&folder), [PORTABLE]);
    let again = cli.mcp(Some(&root), "gearup.remote_download", json!({}));
    assert_eq!(again["alreadyVerified"], true);
    let named = json!({"outDir":"a/b","force":true});
    let named = cli.mcp(Some(&root), "gearup.remote_download", named);
    assert_eq!(named["ok"], true);
    assert_eq!(
        fs::read(root.join("a/b").join(PORTABLE)).unwrap(),
        INSTALLER
    );
}

/// The installer's own name may not lead out of the root either.
#[cfg(unix)]
#[test]
fn a_planted_link_is_replaced_and_not_followed() {
    let (gateway, _storage) = release(info("demand"), INSTALLER);
    let cli = Cli::synced(&gateway, "demand");
    let outside = cli.dir.path().join("outside.exe");
    fs::write(&outside, INSTALLER).unwrap();
    let link = cli.root().join("gearup-remote").join(PORTABLE);
    fs::create_dir(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let root = cli.root();
    let guide = cli.mcp(Some(&root), "gearup.remote_launch_guide", json!({}));
    assert_eq!(guide["installer"]["state"], "different");
    let saved = cli.mcp(Some(&root), "gearup.remote_download", json!({}));
    assert_eq!(saved["alreadyVerified"], false);
    assert!(fs::symlink_metadata(&link).unwrap().is_file());
    assert_eq!(fs::read(&link).unwrap(), INSTALLER);
}

#[test]
fn the_launch_guide_reports_the_local_installer() {
    for (role, _, _, file, launch) in ROLES {
        let (gateway, _storage) = release(info(role), INSTALLER);
        let cli = Cli::synced(&gateway, role);
        let root = cli.root();
        let state = |expected: &str| {
            let guide = cli.run(&["remote", "launch", "--out-dir", "gearup-remote"], 0);
            assert_eq!(guide["installer"]["state"], expected, "{guide}");
            assert_eq!(guide["installer"]["verified"], expected == "verified");
            assert_eq!(guide["launchUrl"], format!("{}{launch}", gateway.url));
            assert_eq!(
                guide["sessionUrl"],
                format!("{}/remote/session", gateway.url)
            );
            assert_eq!(guide["manualConsentRequired"], true);
            assert_eq!(guide["serverNextStep"], "gateway step");
            assert!(guide["opened"].is_null());
            let told = cli.mcp(Some(&root), "gearup.remote_launch_guide", json!({}));
            assert_eq!(told["installer"]["state"], expected);
        };
        state("missing");
        assert!(files(&root).is_empty(), "a guide creates no folder");
        fs::create_dir(root.join("gearup-remote")).unwrap();
        fs::write(root.join("gearup-remote").join(file), "older").unwrap();
        state("different");
        fs::write(root.join("gearup-remote").join(file), INSTALLER).unwrap();
        state("verified");
    }
}

#[test]
fn mcp_guide_works_without_a_file_root_and_never_opens() {
    let (gateway, _storage) = release(info("admin"), INSTALLER);
    let cli = Cli::synced(&gateway, "admin");
    let guide = cli.mcp(None, "gearup.remote_launch_guide", json!({}));
    assert_eq!(guide["ok"], true);
    assert!(guide["installer"]["path"].is_null());
    for (tool, args) in [
        ("gearup.remote_launch_guide", json!({"open":true})),
        ("gearup.remote_download", json!({"open":true})),
        ("gearup.remote_info", json!({"open":true})),
    ] {
        let root = cli.root();
        let error = cli.mcp(Some(&root), tool, args);
        assert_eq!(error["error"], "INVALID_ARGUMENTS", "{tool}");
    }
    let told = cli.mcp(None, "gearup.remote_info", json!({}));
    assert_eq!(told["remoteRole"], "controller");
}

/// Stands in for the browser launcher, so no real browser opens.
#[cfg(unix)]
#[test]
fn only_an_explicit_open_starts_the_browser() {
    use std::os::unix::fs::PermissionsExt;

    // An admin goes straight to the admin page, not through the pages of the other roles.
    for (role, _, _, _, page) in ROLES {
        let (gateway, _storage) = release(info(role), INSTALLER);
        let cli = Cli::synced(&gateway, role);
        let bin = cli.dir.path().join("bin");
        let log = cli.dir.path().join("opened");
        fs::create_dir(&bin).unwrap();
        let launcher = |code: i32| {
            for name in ["open", "xdg-open"] {
                let script =
                    format!("#!/bin/sh\nprintf '%s\\n' \"$#\" \"$@\" > \"$OPENED\"\nexit {code}\n");
                fs::write(bin.join(name), script).unwrap();
                fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        let launch = |args: &[&str], code: i32| {
            let mut cmd = cli.command();
            cmd.env("PATH", &bin).env("OPENED", &log);
            finish(cmd.args(["remote", "launch"]).args(args), code)
        };
        launcher(0);
        assert!(launch(&[], 0)["opened"].is_null());
        assert!(!log.exists());
        assert_eq!(launch(&["--open"], 0)["opened"], true);
        let expected = format!("1\n{}{page}\n", gateway.url);
        assert_eq!(fs::read_to_string(&log).unwrap(), expected);
        launcher(3);
        assert_eq!(launch(&["--open"], 1)["error"], "BROWSER_OPEN_FAILED");
    }
}

#[test]
fn a_cached_manifest_without_the_action_uses_the_route() {
    for (role, _, _, file, _) in ROLES {
        let gateway = gateway(info(role), false, || reply(500, ""));
        let cli = Cli::synced(&gateway, role);
        assert_eq!(cli.run(&["remote", "info"], 0)["fileName"], file);
        let route = format!("GET /api/mcp/remote/download-info?role={role}");
        assert_eq!(gateway.count(&route), 1);
        assert_eq!(gateway.count(&format!("POST /mcp/{role}")), 0);
    }
}

#[test]
fn the_first_use_signs_in_from_the_environment() {
    let (gateway, _storage) = release(info("admin"), INSTALLER);
    let cli = Cli::new(&gateway);
    for command in ["info", "download", "launch"] {
        assert_eq!(cli.run(&["remote", command], 1)["error"], "SYNC_REQUIRED");
    }
    let mut cmd = cli.command();
    cmd.env("GEARUP_SERVER", &gateway.url);
    let told = finish(cmd.args(["remote", "info"]), 0);
    assert_eq!(told["role"], "admin");
    assert_eq!(gateway.count("GET /api/mcp/whoami"), 1);
    // The session is saved, so the server is known from here on.
    assert_eq!(cli.run(&["remote", "info"], 0)["fileName"], SETUP);

    // The token still goes to its pinned origin only.
    let other = Cli::new(&gateway);
    let mut cmd = other.command();
    cmd.env("GEARUP_SERVER", &gateway.url)
        .env("GEARUP_TOKEN_ORIGIN", "https://gearup.kr");
    let denied = finish(cmd.args(["remote", "info"]), 1);
    assert_eq!(denied["error"], "TOKEN_ORIGIN_MISMATCH");
}
