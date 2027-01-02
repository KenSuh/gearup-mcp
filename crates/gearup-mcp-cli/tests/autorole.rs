//! whoami 기반 역할·스코프 자동 감지와 컨텍스트 전환의 통합 시험.
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tempfile::{TempDir, tempdir};

struct Request {
    line: String,
    headers: String,
    body: Value,
}

impl Request {
    fn is(&self, route: &str) -> bool {
        self.line == route
    }
}

type Log = Arc<Mutex<Vec<Request>>>;

/// A gateway that answers by route, so tests do not depend on the number of requests.
struct Gateway {
    url: String,
    log: Log,
}

impl Gateway {
    fn new(answer: impl Fn(&Request) -> (u16, String) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let log = Log::default();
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
                let length = headers
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse()
                            .ok()
                    })
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let request = Request {
                    line: headers
                        .lines()
                        .next()
                        .unwrap()
                        .trim_end_matches(" HTTP/1.1")
                        .to_owned(),
                    headers,
                    body: serde_json::from_slice(&body).unwrap_or_default(),
                };
                let (status, content) = answer(&request);
                seen.lock().unwrap().push(request);
                if status == NO_ANSWER {
                    continue;
                }
                // A client that stops reading at its size limit closes the socket early.
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nLocation: /elsewhere\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",
                    content.len()
                );
            }
        });
        Self { url, log }
    }

    /// Serves `who` and, for each role, a manifest with the given actions.
    fn account(who: Value, manifests: Vec<Value>) -> Self {
        Self::new(move |request| standard(request, &who, &manifests))
    }

    fn lines(&self) -> Vec<String> {
        let log = self.log.lock().unwrap();
        log.iter().map(|r| r.line.clone()).collect()
    }

    fn last_headers(&self, route: &str) -> String {
        let log = self.log.lock().unwrap();
        let found = log.iter().rev().find(|r| r.is(route));
        found.unwrap().headers.clone()
    }
}

fn standard(request: &Request, who: &Value, manifests: &[Value]) -> (u16, String) {
    if request.is(WHOAMI) {
        return (200, who.to_string());
    }
    for manifest in manifests {
        let role = manifest["role"].as_str().unwrap();
        if request.is(&format!("GET /mcp/{role}/manifest")) {
            return (200, signed(manifest));
        }
        if request.is(&format!("POST /mcp/{role}")) {
            let args = &request.body["params"]["arguments"]["input"];
            return (200, rpc(json!({"ok":true,"id":args["id"]})));
        }
    }
    (404, String::new())
}

const WHOAMI: &str = "GET /api/mcp/whoami";
/// A status that makes the gateway hang up without a response.
const NO_ANSWER: u16 = 0;

fn signed(manifest: &Value) -> String {
    let mut manifest = manifest.clone();
    let digest = format!("{:x}", Sha256::digest(manifest.to_string()));
    manifest["manifestSha256"] = json!(digest);
    manifest.to_string()
}

fn rpc(value: Value) -> String {
    json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":value}}).to_string()
}

fn action(id: &str, extra: Value) -> Value {
    let role = id.split('.').next().unwrap();
    let mut action = json!({"role":role,"id":id,"domain":"test","title":"Test","description":"Test",
        "companySwitchRequired":false,"delegatedWorkspaceRequired":false,"mutationRisk":"low",
        "byoAgentPhase":"deterministic_infra","editorKind":null,"interactiveOp":null,
        "apiRoute":"POST /api/mcp/test","binding":"gateway_contract","localEngineCapability":null,
        "inputSchema":{"type":"object"},"outputSchema":{"type":"object"}});
    for (key, value) in extra.as_object().unwrap() {
        action[key] = value.clone();
    }
    action
}

fn manifest(role: &str, actions: Vec<Value>) -> Value {
    json!({"role":role,"byoAgentPhases":["context_fetch","agent_local","validate_save"],"actions":actions})
}

fn demand_manifest() -> Value {
    manifest(
        "demand",
        vec![
            action("demand.company.switch", json!({})),
            action("demand.open", json!({"demandScope":"owner_or_delegate"})),
            action("demand.private", json!({"demandScope":"owner_only"})),
        ],
    )
}

fn supplier_manifest() -> Value {
    manifest(
        "supplier",
        vec![
            action(
                "supplier.company.switch",
                json!({"supplierScope":"owner_or_bound_staff"}),
            ),
            action("supplier.private", json!({"supplierScope":"owner_only"})),
        ],
    )
}

fn supporter_manifest() -> Value {
    let lanes = [
        ("supporter.lane.switch", "any_supporter"),
        ("supporter.head", "association_head"),
        ("supporter.member", "association_member"),
        ("supporter.business", "individual_or_business"),
        ("supporter.settle", "head_or_individual_business"),
    ];
    let mut actions: Vec<_> = lanes
        .iter()
        .map(|(id, lane)| action(id, json!({"supporterLaneScope":lane})))
        .collect();
    actions.push(action(
        "supporter.delegated",
        json!({"supporterLaneScope":"any_supporter","delegatedWorkspaceRequired":true}),
    ));
    manifest("supporter", actions)
}

fn demand_entry() -> Value {
    json!({"role":"demand","scopeHeader":"x-gearup-active-tenant","scopeSelectionRequired":false,
        "activeScopeId":"101","activeAccess":"owner","companies":[
            {"tenantId":"101","companyName":"Own","access":"owner"},
            {"tenantId":"202","companyName":"Other","access":"delegate"}]})
}

fn supplier_entry() -> Value {
    json!({"role":"supplier","scopeHeader":"x-gearup-active-supplier","scopeSelectionRequired":false,
        "activeScopeId":"SUP001","activeAccess":"owner","contractSigned":true,"suppliers":[
            {"supplierCode":"SUP001","companyName":"Own","access":"owner"},
            {"supplierCode":"SUP002","companyName":"Other","access":"staff"}]})
}

fn supporter_entry() -> Value {
    json!({"role":"supporter","scopeHeader":"x-gearup-supporter-lane","scopeSelectionRequired":false,
        "consoleRole":"dual","activeScopeId":"association_member:55","activeLane":"association_member",
        "activeLaneId":"55","lanes":[
            {"id":"association_member:55","lane":"association_member","associationId":"55","label":"Member"},
            {"id":"individual_or_business:88","lane":"individual_or_business","businessId":"88","label":"Business"}],
        "delegatedWorkspaces":[{"workspaceId":"ws_1","supplierCodes":["SUP001"]}]})
}

fn admin_entry() -> Value {
    json!({"role":"admin","email":"admin@example.test","mfaVerified":true,
        "scopeSelectionRequired":false,"activeScopeId":"subject"})
}

fn who(roles: Vec<Value>, default: Option<&str>) -> Value {
    json!({"sub":"secret-subject","kcpVerified":true,"defaultRole":default,
        "roleSelectionRequired":default.is_none() && roles.len() > 1,"roles":roles})
}

struct Cli {
    dir: TempDir,
    server: String,
    authenticated: bool,
}

impl Cli {
    fn new(gateway: &Gateway) -> Self {
        Self {
            dir: tempdir().unwrap(),
            server: gateway.url.clone(),
            authenticated: true,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gearup"));
        cmd.current_dir(self.dir.path())
            .env("GEARUP_SESSION_FILE", self.session_path())
            .env_remove("GEARUP_SERVER")
            .env_remove("GEARUP_FILE_ROOT")
            .env_remove("GEARUP_TOKEN")
            .env_remove("GEARUP_TOKEN_ORIGIN");
        if self.authenticated {
            cmd.env("GEARUP_TOKEN", "fixture")
                .env("GEARUP_TOKEN_ORIGIN", &self.server);
        }
        cmd
    }

    fn session_path(&self) -> std::path::PathBuf {
        self.dir.path().join("session.json")
    }

    fn saved(&self) -> Value {
        serde_json::from_slice(&fs::read(self.session_path()).unwrap()).unwrap()
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        let out = self.command().args(args).arg("--json").output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn sync(&self, extra: &[&str], code: i32) -> Value {
        self.run(&[&["sync", "--server", &self.server], extra].concat(), code)
    }

    fn action(&self, id: &str, input: Value, code: i32) -> Value {
        let input = input.to_string();
        self.run(&["actions", "run", id, "--input-json", &input], code)
    }

    fn mcp(&self, args: &[&str], server: Option<&str>) -> Mcp {
        let mut cmd = self.command();
        if let Some(server) = server {
            cmd.env("GEARUP_SERVER", server);
        }
        Mcp::start(cmd.arg("mcp").args(args))
    }
}

struct Mcp {
    child: Child,
    input: ChildStdin,
    output: std::io::Lines<BufReader<ChildStdout>>,
}

impl Mcp {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut mcp = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
        };
        mcp.request(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26",
            "capabilities":{},"clientInfo":{"name":"autorole","version":"1"}}}));
        writeln!(
            mcp.input,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        mcp
    }

    fn request(&mut self, request: Value) -> Value {
        writeln!(self.input, "{request}").unwrap();
        let reply: Value = serde_json::from_str(&self.output.next().unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], request["id"], "{reply}");
        reply["result"].clone()
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let result = self.request(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}}));
        let value = result["structuredContent"].clone();
        assert_eq!(result["isError"] == true, value["ok"] == false, "{result}");
        value
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn sole_role_and_scope_are_detected() {
    let gateway = Gateway::account(who(vec![demand_entry()], None), vec![demand_manifest()]);
    let cli = Cli::new(&gateway);
    let status = cli.sync(&[], 0);
    assert_eq!(status["role"], "demand");
    assert_eq!(status["company"], "101");
    assert_eq!(status["demandAccess"], "owner");
    assert_eq!(
        gateway.lines(),
        [WHOAMI, "GET /mcp/demand/manifest"],
        "whoami must come before the manifest"
    );
    assert!(
        gateway
            .last_headers(WHOAMI)
            .contains("authorization: Bearer fixture")
    );
    let headers = gateway.last_headers("GET /mcp/demand/manifest");
    assert!(headers.contains("gearup_active_tenant=101"));
    assert!(headers.contains("x-gearup-active-tenant: 101"));
    // The choices are cached without the subject or the momentary active scope.
    let saved = cli.saved();
    let choices = &saved["availableContext"]["roles"][0];
    assert_eq!(choices["companies"][1]["tenantId"], "202");
    assert!(choices["activeScopeId"].is_null());
    assert!(!saved.to_string().contains("secret-subject"));
    assert_eq!(
        cli.run(&["status"], 0)["availableContext"],
        saved["availableContext"]
    );
}

#[test]
fn several_roles_need_a_default_or_a_choice() {
    let roles = vec![demand_entry(), supplier_entry(), admin_entry()];
    let manifests = vec![demand_manifest(), supplier_manifest()];
    let gateway = Gateway::account(who(roles.clone(), None), manifests.clone());
    let cli = Cli::new(&gateway);
    let error = cli.sync(&[], 1);
    assert_eq!(error["error"], "ROLE_SELECTION_REQUIRED");
    let listed: Vec<_> = error["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["role"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["demand", "supplier", "admin"]);
    assert_eq!(error["roles"][0]["companies"][0]["tenantId"], "101");
    assert!(!error.to_string().contains("admin@example.test"));
    assert!(!cli.session_path().exists());

    let gateway = Gateway::account(who(roles, Some("supplier")), manifests);
    let status = Cli::new(&gateway).sync(&[], 0);
    assert_eq!(status["role"], "supplier");
    assert_eq!(status["supplier"], "SUP001");
    assert_eq!(status["supplierAccess"], "owner");
}

#[test]
fn accounts_without_a_usable_role_are_rejected() {
    for roles in [vec![], vec![json!({"role":"auditor"})]] {
        let gateway = Gateway::account(who(roles, None), vec![]);
        let cli = Cli::new(&gateway);
        assert_eq!(cli.sync(&[], 1)["error"], "NO_AUTHORIZED_ROLE");
        assert_eq!(gateway.lines(), [WHOAMI]);
    }
    for body in ["[]", "{}", r#"{"roles":[{"role":"demand","companies":7}]}"#] {
        let gateway = Gateway::new(move |_| (200, body.to_owned()));
        assert_eq!(Cli::new(&gateway).sync(&[], 1)["error"], "INVALID_WHOAMI");
    }
}

#[test]
fn admin_needs_no_scope() {
    let gateway = Gateway::account(
        who(vec![admin_entry()], Some("admin")),
        vec![manifest("admin", vec![action("admin.read", json!({}))])],
    );
    let cli = Cli::new(&gateway);
    assert_eq!(cli.sync(&[], 0)["role"], "admin");
    assert_eq!(cli.saved()["scope"]["company"], Value::Null);
    assert!(!cli.saved().to_string().contains("admin@example.test"));
}

#[test]
fn demand_access_gates_owner_only_actions() {
    let gateway = Gateway::account(who(vec![demand_entry()], None), vec![demand_manifest()]);
    let cli = Cli::new(&gateway);
    let status = cli.sync(&["--company", "202"], 0);
    assert_eq!(status["demandAccess"], "delegate");
    assert_eq!(
        cli.action("demand.private", json!({}), 1)["error"],
        "OWNER_REQUIRED"
    );
    cli.action("demand.open", json!({}), 0);
    let found = cli.run(&["actions", "discover"], 0);
    assert!(!found.to_string().contains("demand.private"));

    cli.sync(&["--company", "101"], 0);
    cli.action("demand.private", json!({}), 0);
    // An owner may ask for less.
    cli.sync(&["--company", "101", "--demand-access", "delegate"], 0);
    assert_eq!(
        cli.action("demand.private", json!({}), 1)["error"],
        "OWNER_REQUIRED"
    );
    // A delegate does not become an owner by asking.
    let status = cli.sync(&["--company", "202", "--demand-access", "owner"], 0);
    assert_eq!(status["demandAccess"], "delegate");

    let error = cli.sync(&["--company", "999"], 1);
    assert_eq!(error["error"], "SCOPE_NOT_AUTHORIZED");
    assert_eq!(error["roles"][0]["companies"][1]["tenantId"], "202");
    assert_eq!(
        cli.sync(&["--supplier", "SUP001"], 1)["error"],
        "CROSS_ROLE_FORBIDDEN"
    );
}

#[test]
fn several_companies_without_an_active_one_need_a_choice() {
    let mut entry = demand_entry();
    entry["activeScopeId"] = Value::Null;
    entry["activeAccess"] = Value::Null;
    entry["scopeSelectionRequired"] = json!(true);
    let gateway = Gateway::account(who(vec![entry.clone()], None), vec![demand_manifest()]);
    let cli = Cli::new(&gateway);
    let error = cli.sync(&[], 1);
    assert_eq!(error["error"], "SCOPE_SELECTION_REQUIRED");
    assert_eq!(error["roles"][0]["companies"][0]["tenantId"], "101");
    assert_eq!(cli.sync(&["--company", "202"], 0)["company"], "202");

    entry["companies"].as_array_mut().unwrap().truncate(1);
    let gateway = Gateway::account(who(vec![entry], None), vec![demand_manifest()]);
    assert_eq!(Cli::new(&gateway).sync(&[], 0)["company"], "101");
}

#[test]
fn company_switch_actions_refresh_access() {
    let gateway = Gateway::account(
        who(vec![demand_entry(), supplier_entry()], Some("demand")),
        vec![demand_manifest(), supplier_manifest()],
    );
    let cli = Cli::new(&gateway);
    cli.sync(&[], 0);
    cli.action("demand.company.switch", json!({"id":"202"}), 0);
    let status = cli.run(&["status"], 0);
    assert_eq!(status["company"], "202");
    assert_eq!(status["demandAccess"], "delegate");
    assert!(
        gateway
            .last_headers("GET /mcp/demand/manifest")
            .contains("gearup_active_tenant=202")
    );
    assert_eq!(
        cli.action("demand.private", json!({}), 1)["error"],
        "OWNER_REQUIRED"
    );

    // Fully stated flags carry no cached choices, so the switch must look the access up.
    cli.sync(
        &[
            "--role",
            "supplier",
            "--supplier",
            "SUP001",
            "--supplier-access",
            "owner",
        ],
        0,
    );
    assert!(cli.saved()["availableContext"].is_null());
    cli.action("supplier.company.switch", json!({"id":"SUP002"}), 0);
    assert_eq!(cli.run(&["status"], 0)["supplierAccess"], "staff");
    assert_eq!(
        cli.action("supplier.private", json!({}), 1)["error"],
        "OWNER_REQUIRED"
    );
    cli.action("supplier.company.switch", json!({"id":"SUP001"}), 0);
    cli.action("supplier.private", json!({}), 0);
}

#[test]
fn company_switch_drops_the_old_access_when_whoami_is_missing() {
    let gateway = Gateway::new(|request| {
        if request.is(WHOAMI) {
            return (404, String::new());
        }
        standard(
            request,
            &Value::Null,
            &[demand_manifest(), supplier_manifest()],
        )
    });
    for (role, scope_flag, access_flag, access, from, to) in [
        (
            "demand",
            "--company",
            "--demand-access",
            "demandAccess",
            "101",
            "202",
        ),
        (
            "supplier",
            "--supplier",
            "--supplier-access",
            "supplierAccess",
            "SUP001",
            "SUP002",
        ),
    ] {
        let cli = Cli::new(&gateway);
        cli.sync(&["--role", role, scope_flag, from, access_flag, "owner"], 0);
        assert_eq!(cli.saved()["scope"][access], "owner");
        cli.action(&format!("{role}.company.switch"), json!({"id":to}), 0);
        let scope = &cli.saved()["scope"];
        assert_eq!(scope[&scope_flag[2..]], to);
        assert!(scope[access].is_null(), "{scope}");
    }
}

#[test]
fn explicit_role_sync_never_loses_the_saved_scope() {
    let cases = [
        (
            demand_entry(),
            demand_manifest(),
            "companies",
            vec!["--company", "202"],
            "x-gearup-active-tenant: 202",
            "gearup_active_tenant=202",
        ),
        (
            supplier_entry(),
            supplier_manifest(),
            "suppliers",
            vec!["--supplier", "SUP002"],
            "x-gearup-active-supplier: SUP002",
            "gearup_active_supplier=SUP002",
        ),
        (
            supporter_entry(),
            supporter_manifest(),
            "lanes",
            vec![
                "--lane",
                "individual_or_business",
                "--lane-id",
                "88",
                "--delegated-workspace",
                "ws_1",
            ],
            "x-gearup-supporter-lane: individual_or_business:88",
            "gearup_mcp_lane=individual_or_business:88",
        ),
    ];
    for (mut entry, manifest, list, select, header, cookie) in cases {
        for key in [
            "activeScopeId",
            "activeAccess",
            "activeLane",
            "activeLaneId",
        ] {
            entry[key] = Value::Null;
        }
        entry["scopeSelectionRequired"] = json!(true);
        let role = entry["role"].as_str().unwrap().to_owned();
        let sync = ["--role", role.as_str()];
        let account = Arc::new(Mutex::new(who(vec![entry.clone()], None)));
        let current = account.clone();
        let outage = Arc::new(Mutex::new(None));
        let failure = outage.clone();
        let gateway = Gateway::new(move |request| {
            if let Some(status) = failure.lock().unwrap().filter(|_| request.is(WHOAMI)) {
                return (status, String::new());
            }
            standard(
                request,
                &current.lock().unwrap(),
                std::slice::from_ref(&manifest),
            )
        });
        let cli = Cli::new(&gateway);

        // Nothing saved yet: the choice is the user's.
        let error = cli.sync(&sync, 1);
        assert_eq!(error["error"], "SCOPE_SELECTION_REQUIRED");
        assert_eq!(error["roles"][0][list], entry[list]);
        assert!(!cli.session_path().exists());

        // A saved scope that is still granted is kept.
        cli.sync(&[&sync[..], &select].concat(), 0);
        let saved = cli.saved();
        let status = cli.sync(&sync, 0);
        assert!(status["whoamiWarning"].is_null());
        assert_eq!(cli.saved()["scope"], saved["scope"]);
        let saved = cli.saved();

        // So is one that whoami cannot confirm, in the session and in every request.
        for (status, reason) in [(404, "HTTP_404"), (NO_ANSWER, "NETWORK_ERROR")] {
            *outage.lock().unwrap() = Some(status);
            let before = gateway.lines().len();
            assert_eq!(cli.sync(&sync, 0)["whoamiWarning"], reason);
            assert_eq!(cli.saved(), saved);
            let manifest_route = format!("GET /mcp/{role}/manifest");
            assert_eq!(gateway.lines()[before..], [manifest_route.as_str(), WHOAMI]);
            let post_route = format!("POST /mcp/{role}");
            cli.mcp(&[], None)
                .call("catalog.list_taxonomies", json!({"kind":"industry"}));
            assert_eq!(gateway.lines()[before + 2..], [post_route.as_str()]);
            for route in [&manifest_route, &post_route] {
                let headers = gateway.last_headers(route);
                assert!(headers.contains(header), "{reason} {headers}");
                assert!(headers.contains(cookie), "{reason} {headers}");
            }
        }
        *outage.lock().unwrap() = None;

        // A scope saved for another server says nothing about this one.
        let mut foreign = saved.clone();
        foreign["server"] = json!("http://127.0.0.1:1");
        fs::write(cli.session_path(), foreign.to_string()).unwrap();
        assert_eq!(cli.sync(&sync, 1)["error"], "SCOPE_SELECTION_REQUIRED");
        assert_eq!(cli.saved(), foreign);
        fs::write(cli.session_path(), saved.to_string()).unwrap();

        // The saved scope was revoked, then the role, then every role.
        let mut others = entry.clone();
        let text = others[list].to_string();
        let text = text.replace("202", "303").replace("SUP002", "SUP003");
        others[list] = serde_json::from_str(&text.replace("88", "89")).unwrap();
        for (roles, reason) in [
            (vec![others], "SCOPE_SELECTION_REQUIRED"),
            (vec![admin_entry()], "ROLE_NOT_AUTHORIZED"),
            (vec![], "NO_AUTHORIZED_ROLE"),
        ] {
            *account.lock().unwrap() = who(roles, None);
            assert_eq!(cli.sync(&sync, 1)["error"], reason);
            assert_eq!(cli.saved(), saved);
        }
    }
}

#[test]
fn explicit_role_sync_replaces_only_the_named_parts() {
    let up = Arc::new(Mutex::new(false));
    let live = up.clone();
    let gateway = Gateway::new(move |request| {
        if request.is(WHOAMI) && !*live.lock().unwrap() {
            return (404, String::new());
        }
        standard(
            request,
            &who(vec![demand_entry(), supporter_entry()], None),
            &[demand_manifest(), supporter_manifest()],
        )
    });
    let cli = Cli::new(&gateway);
    let demand = |extra: &[&str]| {
        let status = cli.sync(&[&["--role", "demand"], extra].concat(), 0);
        (status["company"].clone(), status["demandAccess"].clone())
    };
    demand(&["--company", "101", "--demand-access", "owner"]);
    assert_eq!(
        demand(&["--demand-access", "delegate"]),
        (json!("101"), json!("delegate"))
    );
    assert_eq!(
        demand(&["--company", "101"]),
        (json!("101"), json!("delegate"))
    );
    // Another company never inherits the access.
    assert_eq!(demand(&["--company", "202"]), (json!("202"), Value::Null));

    // A narrower access that the user chose outlives a live lookup. A derived one is looked up.
    demand(&["--company", "101", "--demand-access", "delegate"]);
    *up.lock().unwrap() = true;
    assert_eq!(demand(&[]), (json!("101"), json!("delegate")));
    assert_eq!(
        demand(&["--company", "202"]),
        (json!("202"), json!("delegate"))
    );
    assert_eq!(
        demand(&["--company", "101"]),
        (json!("101"), json!("owner"))
    );

    *up.lock().unwrap() = false;
    let supporter = |extra: &[&str]| {
        cli.sync(&[&["--role", "supporter"], extra].concat(), 0);
        let scope = cli.saved()["scope"].clone();
        [
            scope["lane"].clone(),
            scope["laneId"].clone(),
            scope["delegatedWorkspace"].clone(),
        ]
    };
    // Another role starts without a selection.
    assert_eq!(supporter(&[]), [Value::Null, Value::Null, Value::Null]);
    let member = [json!("association_member"), json!("55"), Value::Null];
    assert_eq!(
        supporter(&["--lane", "association_member", "--lane-id", "55"]),
        member
    );
    assert_eq!(supporter(&["--lane", "association_member"]), member);
    assert_eq!(
        supporter(&["--delegated-workspace", "ws_1"]),
        [json!("association_member"), json!("55"), json!("ws_1")]
    );
    // An ID never moves to another kind of lane.
    assert_eq!(
        supporter(&["--lane", "individual_or_business"]),
        [json!("individual_or_business"), Value::Null, json!("ws_1")]
    );
}

#[test]
fn supporter_lanes_and_workspaces() {
    let gateway = Gateway::account(
        who(vec![supporter_entry()], None),
        vec![supporter_manifest()],
    );
    let cli = Cli::new(&gateway);
    let status = cli.sync(&[], 0);
    assert_eq!(status["supporterLane"], "association_member");
    assert_eq!(status["laneId"], "55");
    assert_eq!(status["delegatedWorkspace"], "ws_1");
    cli.action("supporter.member", json!({}), 0);
    cli.action("supporter.delegated", json!({}), 0);
    let headers = gateway.last_headers("POST /mcp/supporter");
    assert!(headers.contains("x-delegated-workspace-id: ws_1"));
    assert!(headers.contains("x-gearup-supporter-lane: association_member:55"));
    assert_eq!(
        cli.action("supporter.business", json!({}), 1)["error"],
        "SUPPORTER_LANE_REQUIRED"
    );
    // The lane kind alone is enough when the account has one lane of that kind.
    let status = cli.run(&["switch", "--lane", "individual_or_business"], 0);
    assert_eq!(status["laneId"], "88");
    assert_eq!(status["delegatedWorkspace"], "ws_1");
    cli.action("supporter.settle", json!({}), 0);
    cli.action(
        "supporter.lane.switch",
        json!({"id":"association_member:55"}),
        0,
    );
    assert_eq!(cli.run(&["status"], 0)["laneId"], "55");
    for lane in [
        vec!["--lane", "association_head"],
        vec!["--lane", "association_member", "--lane-id", "56"],
    ] {
        let error = cli.run(&[&["switch"][..], &lane].concat(), 1);
        assert_eq!(error["error"], "SCOPE_NOT_AUTHORIZED");
    }
}

#[test]
fn several_workspaces_stay_listed_until_one_is_chosen() {
    let mut entry = supporter_entry();
    entry["consoleRole"] = json!("representative");
    entry["activeScopeId"] = json!("association_head:7");
    entry["activeLane"] = json!("association_head");
    entry["activeLaneId"] = json!("7");
    entry["lanes"] =
        json!([{"id":"association_head:7","lane":"association_head","associationId":"7"}]);
    entry["delegatedWorkspaces"] = json!([{"workspaceId":"ws_1"},{"workspaceId":"ws_2"}]);
    let gateway = Gateway::account(who(vec![entry], None), vec![supporter_manifest()]);
    let cli = Cli::new(&gateway);
    let status = cli.sync(&[], 0);
    assert_eq!(status["supporterLane"], "association_head");
    assert!(status["delegatedWorkspace"].is_null());
    let listed = &status["availableContext"]["roles"][0]["delegatedWorkspaces"];
    assert_eq!(listed[1]["workspaceId"], "ws_2");
    assert_eq!(
        cli.action("supporter.delegated", json!({}), 1)["error"],
        "DELEGATED_WORKSPACE_REQUIRED"
    );
    cli.run(&["switch", "--delegated-workspace", "ws_2"], 0);
    cli.action("supporter.delegated", json!({}), 0);
    cli.action("supporter.head", json!({}), 0);
    assert_eq!(
        cli.run(&["switch", "--delegated-workspace", "ws_3"], 1)["error"],
        "SCOPE_NOT_AUTHORIZED"
    );
}

#[test]
fn pending_enrollment_only_reaches_any_supporter_actions() {
    let mut entry = supporter_entry();
    entry["consoleRole"] = json!("representative_pending");
    entry["activeScopeId"] = json!("pending_enrollment:9");
    entry["activeLane"] = json!("pending_enrollment");
    entry["activeLaneId"] = json!("9");
    entry["lanes"] =
        json!([{"id":"pending_enrollment:9","lane":"pending_enrollment","associationId":"9"}]);
    entry["delegatedWorkspaces"] = json!([]);
    let gateway = Gateway::account(who(vec![entry], None), vec![supporter_manifest()]);
    let cli = Cli::new(&gateway);
    assert_eq!(cli.sync(&[], 0)["supporterLane"], "pending_enrollment");
    for id in ["head", "member", "business", "settle"] {
        assert_eq!(
            cli.action(&format!("supporter.{id}"), json!({}), 1)["error"],
            "SUPPORTER_LANE_REQUIRED"
        );
    }
    cli.action(
        "supporter.lane.switch",
        json!({"id":"pending_enrollment:9"}),
        0,
    );
    cli.sync(&["--lane", "pending_enrollment"], 0);
}

#[test]
fn explicit_role_works_with_and_without_whoami() {
    // No whoami route: the manifest alone is enough.
    let gateway = Gateway::new(|request| {
        if request.is("GET /mcp/demand/manifest") {
            (200, signed(&demand_manifest()))
        } else {
            (404, String::new())
        }
    });
    let cli = Cli::new(&gateway);
    let status = cli.sync(&["--role", "demand", "--company", "101"], 0);
    assert_eq!(status["company"], "101");
    assert!(status["demandAccess"].is_null());
    assert_eq!(status["whoamiWarning"], "HTTP_404");
    assert_eq!(cli.sync(&[], 1)["error"], "HTTP_404");
    let mut anonymous = Cli::new(&gateway);
    anonymous.authenticated = false;
    let before = gateway.lines().len();
    anonymous.sync(&["--role", "demand"], 0);
    assert_eq!(gateway.lines()[before..], ["GET /mcp/demand/manifest"]);

    // With whoami: only what the caller left out is filled in, and the new scope gets its own manifest.
    let gateway = Gateway::account(
        who(vec![demand_entry(), supplier_entry()], None),
        vec![demand_manifest(), supplier_manifest()],
    );
    let cli = Cli::new(&gateway);
    let status = cli.sync(&["--role", "supplier"], 0);
    assert_eq!(status["supplier"], "SUP001");
    assert_eq!(status["supplierAccess"], "owner");
    let manifest_route = "GET /mcp/supplier/manifest";
    assert_eq!(gateway.lines(), [manifest_route, WHOAMI, manifest_route]);
    let status = cli.sync(&["--role", "supplier", "--supplier", "SUP002"], 0);
    assert_eq!(status["supplierAccess"], "staff");
}

#[test]
fn manifest_file_supplies_the_role() {
    let gateway = Gateway::account(json!({}), vec![]);
    let cli = Cli::new(&gateway);
    let file = cli.dir.path().join("m.json");
    let args = ["--manifest-file", "m.json"];
    fs::write(&file, supplier_manifest().to_string()).unwrap();
    assert_eq!(cli.sync(&args, 0)["role"], "supplier");
    for (flag, value) in [("--role", "demand"), ("--company", "1")] {
        let error = cli.sync(&[&args[..], &[flag, value]].concat(), 1);
        assert_eq!(error["error"], "CROSS_ROLE_FORBIDDEN");
    }
    fs::write(&file, manifest("auditor", vec![]).to_string()).unwrap();
    assert_eq!(cli.sync(&args, 1)["error"], "INVALID_MANIFEST_ROLE");
    let bad = action("demand.bad", json!({"demandScope":"anyone"}));
    fs::write(&file, manifest("demand", vec![bad]).to_string()).unwrap();
    assert_eq!(cli.sync(&args, 1)["error"], "INVALID_ACTION_DESCRIPTOR");
    assert!(gateway.lines().is_empty());
}

#[test]
fn whoami_keeps_the_token_and_size_guards() {
    let gateway = Gateway::new(|_| (200, " ".repeat(1024 * 1024 + 1)));
    let mut cli = Cli::new(&gateway);
    assert_eq!(cli.sync(&[], 1)["error"], "RESPONSE_TOO_LARGE");
    let args = ["whoami", "--server", &gateway.url];
    assert_eq!(cli.run(&args, 1)["error"], "RESPONSE_TOO_LARGE");

    let before = gateway.lines().len();
    cli.server = "http://127.0.0.1:1".into(); // Only changes the pinned origin below.
    for command in [&args[..], &["sync", "--server", &gateway.url]] {
        assert_eq!(cli.run(command, 1)["error"], "TOKEN_ORIGIN_MISMATCH");
        let out = cli
            .command()
            .env_remove("GEARUP_TOKEN_ORIGIN")
            .args(command)
            .arg("--json")
            .output()
            .unwrap();
        let error: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(error["error"], "TOKEN_ORIGIN_REQUIRED");
    }
    assert_eq!(gateway.lines().len(), before, "no request may be sent");

    let gateway = Gateway::new(|_| (302, String::new()));
    assert_eq!(Cli::new(&gateway).sync(&[], 1)["error"], "HTTP_302");
    assert_eq!(gateway.lines(), [WHOAMI], "redirects must not be followed");
}

#[test]
fn whoami_reports_live_then_cached_choices() {
    let account = who(vec![demand_entry(), admin_entry()], Some("demand"));
    let up = Arc::new(Mutex::new(true));
    let switch = up.clone();
    let gateway = Gateway::new(move |request| {
        if *switch.lock().unwrap() || !request.is(WHOAMI) {
            standard(request, &account, &[demand_manifest()])
        } else {
            (404, String::new())
        }
    });
    let cli = Cli::new(&gateway);
    assert_eq!(cli.run(&["whoami"], 1)["error"], "SYNC_REQUIRED");
    let live = cli.run(&["whoami", "--server", &gateway.url], 0);
    assert_eq!(live["source"], "gateway");
    assert_eq!(live["roles"][0]["activeScopeId"], "101");
    assert_eq!(live["roles"][1]["email"], "admin@example.test");
    assert!(live["sub"].is_null() && live["active"].is_null());
    cli.sync(&["--company", "202"], 0);
    let live = cli.run(&["whoami"], 0);
    assert_eq!(live["active"]["scope"]["company"], "202");
    *up.lock().unwrap() = false;
    let cached = cli.run(&["whoami"], 0);
    assert_eq!(cached["source"], "session");
    assert_eq!(cached["whoamiWarning"], "HTTP_404");
    assert_eq!(cached["roles"][0]["companies"][1]["access"], "delegate");
}

#[test]
fn cli_switches_roles_and_scopes() {
    let gateway = Gateway::account(
        who(
            vec![demand_entry(), supplier_entry(), supporter_entry()],
            Some("demand"),
        ),
        vec![demand_manifest(), supplier_manifest(), supporter_manifest()],
    );
    let cli = Cli::new(&gateway);
    assert_eq!(
        cli.run(&["switch", "--role", "demand"], 1)["error"],
        "SYNC_REQUIRED"
    );
    cli.sync(&[], 0);
    assert_eq!(cli.run(&["switch"], 1)["error"], "SWITCH_TARGET_REQUIRED");
    let before = cli.saved();
    assert_eq!(
        cli.run(&["switch", "--supplier", "SUP001"], 1)["error"],
        "CROSS_ROLE_FORBIDDEN"
    );
    let error = cli.run(&["switch", "--role", "admin"], 1);
    assert_eq!(error["error"], "ROLE_NOT_AUTHORIZED");
    assert_eq!(cli.saved(), before, "a failed switch keeps the session");

    let status = cli.run(&["switch", "--company", "202"], 0);
    assert_eq!(status["demandAccess"], "delegate");
    // Naming the current role again keeps the chosen company.
    let status = cli.run(&["switch", "--role", "demand"], 0);
    assert_eq!(status["company"], "202");
    let status = cli.run(&["switch", "--role", "supplier", "--supplier", "SUP002"], 0);
    assert_eq!(status["role"], "supplier");
    assert_eq!(status["supplierAccess"], "staff");
    assert!(status["company"].is_null());
    let status = cli.run(&["switch", "--role", "supporter"], 0);
    assert_eq!(status["supporterLane"], "association_member");
    assert!(
        gateway
            .last_headers("GET /mcp/supporter/manifest")
            .contains("gearup_mcp_lane=association_member:55")
    );
}

#[test]
fn unpinned_mcp_signs_in_and_follows_switches() {
    let gateway = Gateway::account(
        who(vec![demand_entry(), supplier_entry()], Some("demand")),
        vec![demand_manifest(), supplier_manifest()],
    );
    let cli = Cli::new(&gateway);
    let mut mcp = cli.mcp(&[], Some(&gateway.url));
    let tools = mcp.request(json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}));
    for name in ["gearup.whoami", "gearup.switch_context"] {
        let tools = tools["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == name), "{name}");
    }
    let status = mcp.call("gearup.status", json!({}));
    assert_eq!(status["role"], "demand");
    assert_eq!(status["company"], "101");
    let who = mcp.call("gearup.whoami", json!({}));
    assert_eq!(who["roles"].as_array().unwrap().len(), 2);
    assert_eq!(who["active"]["role"], "demand");

    let status = mcp.call(
        "gearup.switch_context",
        json!({"role":"supplier","supplier":"SUP002"}),
    );
    assert_eq!(status["supplierAccess"], "staff");
    let denied = mcp.call(
        "gearup.run_action",
        json!({"actionId":"supplier.private","input":{}}),
    );
    assert_eq!(denied["error"], "OWNER_REQUIRED");
    let denied = mcp.call(
        "gearup.run_action",
        json!({"actionId":"demand.open","input":{}}),
    );
    assert_eq!(denied["error"], "CROSS_ROLE_FORBIDDEN");
    for (args, error) in [
        (json!({}), "SWITCH_TARGET_REQUIRED"),
        (json!({"laneId":"1"}), "INVALID_SCOPE"),
        (json!({"company":"1; x=2","role":"demand"}), "INVALID_SCOPE"),
        (json!({"role":"root"}), "INVALID_SWITCH_TARGET"),
        (json!({"supplierAccess":"owner"}), "INVALID_SWITCH_TARGET"),
    ] {
        assert_eq!(mcp.call("gearup.switch_context", args)["error"], error);
    }
    assert_eq!(cli.run(&["status"], 0)["supplier"], "SUP002");
}

#[test]
fn unpinned_mcp_stays_inside_the_file_root() {
    let gateway = Gateway::account(json!({}), vec![]);
    let cli = Cli::new(&gateway);
    fs::write(cli.dir.path().join("plan.json"), "{}").unwrap();
    let mut mcp = cli.mcp(&[], None);
    let result = mcp.call("floorplan.validate", json!({"input":"plan.json"}));
    assert_eq!(result["error"], "FILE_ROOT_REQUIRED");
    assert_eq!(
        mcp.call("gearup.discover_actions", json!({}))["error"],
        "SYNC_REQUIRED"
    );
}

#[test]
fn unpinned_mcp_lets_the_agent_choose_a_role() {
    let gateway = Gateway::account(
        who(vec![demand_entry(), supplier_entry()], None),
        vec![demand_manifest(), supplier_manifest()],
    );
    let cli = Cli::new(&gateway);
    let mut mcp = cli.mcp(&[], Some(&gateway.url));
    let status = mcp.call("gearup.status", json!({}));
    assert_eq!(status["syncError"]["error"], "ROLE_SELECTION_REQUIRED");
    let error = mcp.call("gearup.discover_actions", json!({}));
    assert_eq!(error["error"], "ROLE_SELECTION_REQUIRED");
    assert_eq!(error["roles"][1]["role"], "supplier");
    let status = mcp.call("gearup.switch_context", json!({"role":"supplier"}));
    assert_eq!(status["supplier"], "SUP001");
    let found = mcp.call("gearup.discover_actions", json!({}));
    assert_eq!(found["actions"].as_array().unwrap().len(), 2);
}

#[test]
fn pinned_mcp_cannot_change_role() {
    let gateway = Gateway::account(
        who(vec![demand_entry(), supplier_entry()], Some("demand")),
        vec![demand_manifest(), supplier_manifest()],
    );
    let cli = Cli::new(&gateway);
    cli.sync(&[], 0);
    let mut mcp = cli.mcp(&["--role", "demand"], None);
    let before = (cli.saved(), gateway.lines().len());
    let denied = mcp.call("gearup.switch_context", json!({"role":"supplier"}));
    assert_eq!(denied["error"], "CROSS_ROLE_FORBIDDEN");
    assert_eq!((cli.saved(), gateway.lines().len()), before);
    let status = mcp.call("gearup.switch_context", json!({"company":"202"}));
    assert_eq!(status["demandAccess"], "delegate");

    let mut other = cli.mcp(&["--role", "supplier"], None);
    for (tool, args) in [
        ("gearup.status", json!({})),
        ("gearup.whoami", json!({})),
        ("gearup.switch_context", json!({"supplier":"SUP001"})),
    ] {
        assert_eq!(other.call(tool, args)["error"], "CROSS_ROLE_FORBIDDEN");
    }
}

#[test]
fn sync_tool_notices_a_changed_grant() {
    let access = Arc::new(Mutex::new("owner"));
    let current = access.clone();
    let gateway = Gateway::new(move |request| {
        let mut entry = demand_entry();
        entry["companies"][0]["access"] = json!(*current.lock().unwrap());
        standard(request, &who(vec![entry], None), &[demand_manifest()])
    });
    let cli = Cli::new(&gateway);
    cli.sync(&[], 0);
    let mut mcp = cli.mcp(&[], None);
    *access.lock().unwrap() = "delegate";
    let status = mcp.call("gearup.sync", json!({}));
    assert_eq!(status["demandAccess"], "delegate");
    *access.lock().unwrap() = "owner";
    let status = mcp.call("gearup.sync", json!({}));
    assert_eq!(status["demandAccess"], "owner");
}

#[test]
fn a_user_access_cap_holds_until_the_user_lifts_it() {
    let demand = (demand_entry(), demand_manifest(), "companies", "delegate");
    let supplier = (supplier_entry(), supplier_manifest(), "suppliers", "staff");
    for (entry, manifest, list, narrow) in [demand, supplier] {
        let role = entry["role"].as_str().unwrap().to_owned();
        let (scope_flag, access_flag, access_key, own, other) = if role == "demand" {
            ("--company", "--demand-access", "demandAccess", "101", "202")
        } else {
            (
                "--supplier",
                "--supplier-access",
                "supplierAccess",
                "SUP001",
                "SUP002",
            )
        };
        let private = format!("{role}.private");
        let switch_action = format!("{role}.company.switch");
        // What whoami grants on the own company. None makes whoami unavailable.
        let grant = Arc::new(Mutex::new(Some("owner")));
        let current = grant.clone();
        let document = manifest.clone();
        let gateway = Gateway::new(move |request| {
            let Some(access) = *current.lock().unwrap() else {
                if request.is(WHOAMI) {
                    return (404, String::new());
                }
                return standard(request, &Value::Null, std::slice::from_ref(&manifest));
            };
            let mut entry = entry.clone();
            entry["activeAccess"] = json!(access);
            entry[list][0]["access"] = json!(access);
            entry[list][1]["access"] = json!("owner");
            standard(
                request,
                &who(vec![entry], None),
                std::slice::from_ref(&manifest),
            )
        });
        let cli = Cli::new(&gateway);
        let file = cli.dir.path().join("m.json");
        fs::write(file, document.to_string()).unwrap();
        let sync = ["--role", role.as_str()];
        let select = ["--role", role.as_str(), scope_flag, own];
        let check = |expected: &str, step: &str| {
            let status = cli.run(&["status"], 0);
            assert_eq!(status[access_key], expected, "{role} {step}");
            let found = cli.run(&["actions", "discover"], 0).to_string();
            assert_eq!(
                found.contains(&private),
                expected == "owner",
                "{role} {step}"
            );
        };
        let refresh = |path: &str| {
            match path {
                "switch" => cli.run(&["switch", "--role", &role], 0),
                "switch to the same company" => cli.run(&["switch", scope_flag, own], 0),
                "sync with a role" => cli.sync(&sync, 0),
                "sync with a role and company" => cli.sync(&select, 0),
                "sync without flags" => cli.sync(&[], 0),
                "sync tool" => cli.mcp(&[], None).call("gearup.sync", json!({})),
                "switch action" => cli.action(&switch_action, json!({"id":own}), 0),
                _ => unreachable!(),
            };
        };
        let paths = [
            "switch",
            "switch to the same company",
            "sync with a role",
            "sync with a role and company",
            "sync without flags",
            "sync tool",
            "switch action",
        ];
        for path in paths {
            // A cap the user set holds whatever the gateway grants in between.
            *grant.lock().unwrap() = Some("owner");
            cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
            check(narrow, "capped");
            for access in ["owner", narrow, "owner"] {
                *grant.lock().unwrap() = Some(access);
                refresh(path);
                check(narrow, path);
            }
            assert_eq!(
                cli.action(&private, json!({}), 1)["error"],
                "OWNER_REQUIRED"
            );

            // Asking for owner lifts it. From then on the access follows the gateway.
            cli.sync(&[&sync[..], &[access_flag, "owner"]].concat(), 0);
            check("owner", "lifted");
            for access in [narrow, "owner"] {
                *grant.lock().unwrap() = Some(access);
                refresh(path);
                check(access, path);
            }
        }

        // The cap also holds if it was set while the gateway granted no more than that.
        *grant.lock().unwrap() = Some(narrow);
        cli.sync(&[&sync[..], &[access_flag, narrow]].concat(), 0);
        *grant.lock().unwrap() = Some("owner");
        refresh("switch");
        check(narrow, "capped while narrow");

        // It outlives a missing whoami and a manifest import.
        *grant.lock().unwrap() = None;
        refresh("sync with a role");
        check(narrow, "whoami unavailable");
        cli.sync(&["--manifest-file", "m.json", scope_flag, own], 0);
        check(narrow, "manifest import");
        *grant.lock().unwrap() = Some("owner");
        refresh("sync with a role");
        check(narrow, "whoami back");

        // It belongs to one company: another one starts without it, by every way of switching.
        for by_action in [false, true] {
            cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
            if by_action {
                cli.action(&switch_action, json!({"id":other}), 0);
            } else {
                cli.run(&["switch", scope_flag, other], 0);
            }
            check("owner", "other company");
            assert!(cli.saved()["scope"]["accessCap"].is_null());
        }
        cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
        cli.sync(&[&sync[..], &[scope_flag, other]].concat(), 0);
        check("owner", "other company by sync");

        // A manifest import keeps the selection with its cap. Another company starts without it.
        let import = ["--manifest-file", "m.json"];
        let import_role = [&sync[..], &import].concat();
        for import in [&import[..], &import_role] {
            cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
            cli.sync(import, 0);
            check(narrow, "import without a company");
            assert_eq!(cli.saved()["scope"][&scope_flag[2..]], own);
            cli.run(&["switch", scope_flag, other], 0);
            check("owner", "other company after an import");
            assert!(cli.saved()["scope"]["accessCap"].is_null());

            cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
            cli.sync(&[import, &[scope_flag, other]].concat(), 0);
            let scope = &cli.saved()["scope"];
            assert_eq!(scope[&scope_flag[2..]], other);
            assert!(scope["accessCap"].is_null() && scope[access_key].is_null());

            // An access that only the gateway lowered does not become a cap by importing.
            *grant.lock().unwrap() = Some(narrow);
            cli.sync(&[&select[..], &[access_flag, "owner"]].concat(), 0);
            cli.sync(import, 0);
            check(narrow, "import under a lower grant");
            *grant.lock().unwrap() = Some("owner");
            refresh("sync with a role");
            check("owner", "grant raised after an import");

            // A cap saved without a company belongs to none, so no company picks it up.
            for by_action in [false, true] {
                fs::remove_file(cli.session_path()).unwrap();
                cli.sync(&[import, &[access_flag, narrow]].concat(), 0);
                if by_action {
                    cli.action(&switch_action, json!({"id":other}), 0);
                } else {
                    cli.run(&["switch", scope_flag, other], 0);
                }
                check("owner", "other company after a cap without a company");
                assert!(cli.saved()["scope"]["accessCap"].is_null());
            }
        }

        // The switch action to the company that is already active keeps the cap, also after an
        // import and without whoami.
        for imported in [false, true] {
            for access in [Some("owner"), None] {
                *grant.lock().unwrap() = Some("owner");
                cli.sync(&[&select[..], &[access_flag, narrow]].concat(), 0);
                if imported {
                    cli.sync(&import, 0);
                }
                *grant.lock().unwrap() = access;
                refresh("switch action");
                check(narrow, "switch action to the same company");
                assert_eq!(cli.saved()["scope"]["accessCap"], narrow);
            }
        }
        *grant.lock().unwrap() = Some("owner");
        cli.sync(&[&select[..], &[access_flag, "owner"]].concat(), 0);

        // Sessions saved before the cap had its own field still show it: less than was granted.
        cli.sync(&select, 0);
        let mut old = cli.saved();
        old["scope"][access_key] = json!(narrow);
        assert!(old["scope"]["accessCap"].is_null());
        fs::write(cli.session_path(), old.to_string()).unwrap();
        refresh("switch");
        check(narrow, "older session");
    }
}

#[test]
fn sessions_from_before_whoami_still_load() {
    let gateway = Gateway::account(json!({}), vec![demand_manifest()]);
    let cli = Cli::new(&gateway);
    let document = demand_manifest();
    let old = json!({"server":gateway.url,"tokenOrigin":gateway.url,"role":"demand",
        "scope":{"company":"101","supplier":null,"supplierAccess":null,"lane":null,"laneId":null,"delegatedWorkspace":null},
        "manifest":{"sha256":format!("{:x}", Sha256::digest(document.to_string())),"document":document}});
    fs::write(cli.session_path(), old.to_string()).unwrap();
    assert_eq!(cli.run(&["status"], 0)["company"], "101");
    // The gateway decides while the access is unknown.
    cli.action("demand.private", json!({}), 0);
}
