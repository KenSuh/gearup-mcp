#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::tempdir;

use sha2::{Digest, Sha256};
use std::{io::Read, net::TcpListener, thread, time::Duration};

type CapturedRequests = thread::JoinHandle<Vec<(String, Vec<u8>)>>;

#[test]
fn supplier_local_action_and_owner_filter() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut local = action("supplier.detail.validate_landing", "read");
    local["role"] = json!("supplier");
    local["supplierScope"] = json!("owner_or_bound_staff");
    local["localEngineCapability"] = json!("gearup-landing-validator");
    local["binding"] = json!("local");
    local["apiRoute"] = json!("LOCAL_RUST_ENGINE");
    let mut owner = action("supplier.private", "read");
    owner["role"] = json!("supplier");
    owner["supplierScope"] = json!("owner_only");
    let mut m = manifest(vec![local, owner]);
    m["role"] = json!("supplier");
    fs::write(dir.join("m.json"), m.to_string()).unwrap();
    run(
        dir,
        &[
            "sync",
            "--role",
            "supplier",
            "--server",
            "http://localhost",
            "--supplier",
            "S1",
            "--supplier-access",
            "staff",
            "--manifest-file",
            "m.json",
        ],
        0,
    );
    assert_eq!(
        run(dir, &["actions", "discover"], 0)["actions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        run(
            dir,
            &["actions", "run", "supplier.private", "--input-json", "{}"],
            1
        )["error"],
        "OWNER_REQUIRED"
    );
    let pixel = json!({"bytesBase64":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="});
    let photo = run(
        dir,
        &[
            "media",
            "optimize-photo",
            "--input-json",
            &pixel.to_string(),
        ],
        0,
    );
    let poster = photo["result"]["bytesBase64"].as_str().unwrap();
    let html = format!(
        r#"<!doctype html><html lang="ko"><head><title>Title</title></head><body><main><img src="data:image/webp;base64,{poster}" alt=""></main></body></html>"#
    );
    fs::write(dir.join("ok.html"), html).unwrap();
    assert_eq!(
        run(
            dir,
            &[
                "landing", "validate", "--kind", "html", "--input", "ok.html"
            ],
            0
        )["runtimeId"],
        "gearup-sandbox-v2"
    );
    assert_eq!(
        run(
            dir,
            &[
                "actions",
                "run",
                "supplier.detail.validate_landing",
                "--input-json",
                r#"{"bundlePath":"ok.html"}"#
            ],
            0
        ),
        json!({"valid":true,"errors":[]})
    );
}

/// An 8 x 6 pixel PNG with an L-shaped wall.
const L_SHAPE: &str = "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAGCAAAAADbboAnAAAAFklEQVR4nGP4DwUM/xkYMBkggMyAAgCcwx/hrEAcqgAAAABJRU5ErkJggg==";

#[test]
fn demand_floorplan_action_runs_the_local_engine() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join("root");
    fs::create_dir(&root).unwrap();
    let image = STANDARD.decode(L_SHAPE).unwrap();
    fs::write(root.join("plan.png"), &image).unwrap();
    fs::write(dir.join("outside.png"), &image).unwrap();
    let local = |id: &str, engine: &str| {
        let mut local = action(id, "low");
        local["localEngineCapability"] = json!(engine);
        local["binding"] = json!("local");
        local["apiRoute"] = json!("LOCAL_RUST_ENGINE");
        local
    };
    let id = "demand.application.vectorize";
    sync(
        dir,
        manifest(vec![
            local(id, "gearup-floorplan"),
            local("demand.application.unknown", "gearup-unknown"),
        ]),
        0,
    );
    let cli = |id: &str, input: Value, code: i32| {
        run(
            dir,
            &["actions", "run", id, "--input-json", &input.to_string()],
            code,
        )
    };
    for (input, unit, view_box) in [
        (json!({}), "px", "0 0 8 6"),
        (
            json!({"widthMm":8000,"depthMm":6000}),
            "mm",
            "0 0 8000 6000",
        ),
    ] {
        let mut input = input;
        input["sourcePath"] = json!("root/plan.png");
        let reply = cli(id, input, 0);
        assert_eq!(reply["result"]["unit"], unit, "{reply}");
        let svg = reply["result"]["svg"].as_str().unwrap();
        assert!(svg.contains(&format!("viewBox=\"{view_box}\"")), "{svg}");
        assert!(svg.contains("data-kind=\"boundary\""), "{svg}");
    }
    for (input, expected) in [
        (
            json!({"sourcePath":"root/plan.png","widthMm":8000}),
            "FLOORPLAN_SIZE_INCOMPLETE",
        ),
        (
            json!({"sourcePath":"root/plan.png","width_mm":8000}),
            "INVALID_ACTION_INPUT",
        ),
        (
            json!({"sourcePath":"root/plan.png","widthMm":null,"depthMm":null}),
            "INVALID_ACTION_INPUT",
        ),
        (json!({}), "INVALID_ACTION_INPUT"),
        (json!({"sourcePath":"missing.png"}), "INPUT_OPEN_FAILED"),
    ] {
        assert_eq!(cli(id, input, 1)["error"], expected);
    }
    assert_eq!(
        cli("demand.application.unknown", json!({}), 1)["error"],
        "UNKNOWN_LOCAL_ENGINE"
    );

    // MCP callers only reach files beneath GEARUP_FILE_ROOT.
    let call = |path: &str| json!({"name":"gearup.run_action","arguments":{"actionId":id,"input":{"sourcePath":path}}});
    let replies = stdio_calls(
        gearup(dir).env("GEARUP_FILE_ROOT", &root),
        vec![
            call("plan.png"),
            call("missing.png"),
            call("../outside.png"),
            call("/etc/passwd"),
            call("/definitely-nonexistent-host-file-xyz"),
        ],
    );
    assert_eq!(replies[0]["structuredContent"]["result"]["unit"], "px");
    assert_eq!(
        replies[1]["structuredContent"]["error"],
        "INPUT_OPEN_FAILED"
    );
    // The answer does not tell whether a file outside the root exists.
    for reply in &replies[2..] {
        assert_eq!(reply["isError"], true);
        assert_eq!(reply["structuredContent"]["error"], "PATH_OUTSIDE_ROOT");
        assert_eq!(reply["structuredContent"], replies[2]["structuredContent"]);
    }
    // Links are refused even if they stay in the root.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".", root.join("near")).unwrap();
        std::os::unix::fs::symlink("plan.png", root.join("alias.png")).unwrap();
        for reply in stdio_calls(
            gearup(dir).env("GEARUP_FILE_ROOT", &root),
            vec![call("near/plan.png"), call("alias.png")],
        ) {
            assert_eq!(reply["structuredContent"]["error"], "PATH_OUTSIDE_ROOT");
        }
    }
    let replies = stdio_calls(
        gearup(dir).env_remove("GEARUP_FILE_ROOT"),
        vec![call("plan.png")],
    );
    assert_eq!(
        replies[0]["structuredContent"]["error"],
        "FILE_ROOT_REQUIRED"
    );
}

#[test]
fn an_editor_opens_at_a_base_revision() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut open = action("demand.editor.freecut.open", "low");
    open["editorKind"] = json!("freecut");
    open["interactiveOp"] = json!("open");
    let opened = || rpc(json!({"sessionUrl":"https://gearup.kr/editor"}));
    let (server, worker) = mock(vec![
        signed(manifest(vec![open])),
        opened(),
        opened(),
        opened(),
        opened(),
    ]);
    run(dir, &["sync", "--server", &server, "--role", "demand"], 0);
    let editor = ["editor", "open", "--kind", "freecut", "--resource-id", "42"];
    for revision in [
        &[][..],
        &["--base-revision", "7"],
        &["--base-revision", "r7"],
    ] {
        run(dir, &[&editor, revision].concat(), 0);
    }
    let inspect = [
        "editor",
        "inspect",
        "--kind",
        "freecut",
        "--base-revision",
        "7",
    ];
    assert_eq!(run(dir, &inspect, 2)["error"], "INVALID_ARGUMENTS");
    let args = json!({"editorKind":"freecut","resourceId":"42","baseRevision":7});
    let replies = stdio_calls(
        &mut gearup(dir),
        vec![json!({"name":"editor.open","arguments":args})],
    );
    assert_ne!(replies[0]["isError"], true, "{replies:?}");
    let sent: Vec<Value> = worker.join().unwrap()[1..]
        .iter()
        .map(|(_, body)| serde_json::from_slice::<Value>(body).unwrap()["params"].clone())
        .collect();
    assert!(sent.iter().all(|call| call["name"] == "editor.open"));
    assert_eq!(
        sent[0]["arguments"],
        json!({"editorKind":"freecut","resourceId":"42"})
    );
    assert_eq!(sent[1]["arguments"], args);
    assert_eq!(sent[2]["arguments"]["baseRevision"], "r7");
    assert_eq!(sent[3]["arguments"], args);
}

/// The results of these `tools/call` requests to a stdio MCP server for the demand role.
fn stdio_calls(command: &mut Command, calls: Vec<Value>) -> Vec<Value> {
    let mut child = command
        .args(["mcp", "--role", "demand"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut tx = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut answer = || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap();
    writeln!(tx, "{}", initialize()).unwrap();
    answer();
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    writeln!(tx, "{ready}").unwrap();
    let results = calls
        .into_iter()
        .map(|params| {
            let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":params});
            writeln!(tx, "{call}").unwrap();
            answer()["result"].take()
        })
        .collect();
    drop(tx);
    assert!(child.wait().unwrap().success());
    results
}

#[test]
fn company_switch_refreshes_scope_and_actions() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let old = manifest(vec![action("demand.company.switch", "low")]);
    fs::write(dir.join("initial.json"), old.to_string()).unwrap();
    let updated = manifest(vec![action("demand.studio.list", "read")]);
    let (server, worker) = mock(vec![rpc(json!({"id":"new"})), signed(updated)]);
    run(
        dir,
        &[
            "sync",
            "--role",
            "demand",
            "--server",
            &server,
            "--company",
            "old",
            "--manifest-file",
            "initial.json",
        ],
        0,
    );
    run(
        dir,
        &[
            "actions",
            "run",
            "company.switch",
            "--input-json",
            r#"{"tenant_id":"new"}"#,
        ],
        0,
    );
    let requests = worker.join().unwrap();
    assert!(requests[0].0.contains("gearup_active_tenant=old"));
    assert!(requests[1].0.contains("gearup_active_tenant=new"));
    assert_eq!(run(dir, &["status"], 0)["company"], "new");
    assert_eq!(
        run(dir, &["actions", "discover"], 0)["actions"][0]["id"],
        "demand.studio.list"
    );
}

#[test]
fn hwpx_patch_preserves_revision_contract() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut zip = zip::ZipWriter::new(fs::File::create(dir.join("doc.hwpx")).unwrap());
    for (part, text) in [
        ("mimetype", "application/hwp+zip"),
        ("Contents/section0.xml", "<hp:p><hp:t>First</hp:t></hp:p>"),
    ] {
        zip.start_file(part, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap();
    let original = run(dir, &["ooxml", "hwpx-inspect", "--input", "doc.hwpx"], 0);
    let request = json!({"request":{"expected_revision_sha256":original["result"]["revision_sha256"],
        "patches":[{"kind":"text","part":"Contents/section0.xml","run":0,"text":"Revised"}]}});
    let changed = run(
        dir,
        &[
            "ooxml",
            "hwpx-patch",
            "--input",
            "doc.hwpx",
            "--input-json",
            &request.to_string(),
        ],
        0,
    );
    let payload = json!({"bytes_base64":changed["result"]["bytes_base64"]});
    let reopened = run(
        dir,
        &[
            "ooxml",
            "hwpx-inspect",
            "--input-json",
            &payload.to_string(),
        ],
        0,
    );
    assert_eq!(
        reopened["result"]["sections"][0]["runs"][0]["text"],
        "Revised"
    );
    assert_eq!(
        reopened["result"]["revision_sha256"],
        changed["result"]["new_revision_sha256"]
    );
}

fn signed(mut value: Value) -> (&'static str, String) {
    value["manifestSha256"] = json!(format!("{:x}", Sha256::digest(value.to_string())));
    ("application/json", value.to_string())
}

fn mock(responses: Vec<(&'static str, String)>) -> (String, CapturedRequests) {
    mock_with(responses, |_| "200 OK")
}

fn mock_with(
    responses: Vec<(&'static str, String)>,
    status: impl Fn(usize) -> &'static str + Send + 'static,
) -> (String, CapturedRequests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_on(listener, responses, status)
}

fn mock_on(
    listener: TcpListener,
    responses: Vec<(&'static str, String)>,
    status: impl Fn(usize) -> &'static str + Send + 'static,
) -> (String, CapturedRequests) {
    let url = format!("http://{}", listener.local_addr().unwrap());
    let worker = thread::spawn(move || {
        let mut requests = Vec::new();
        for (mime, content) in responses {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut headers).unwrap(), 0);
            }
            let n = headers
                .to_lowercase()
                .lines()
                .find_map(|s| {
                    s.strip_prefix("content-length: ")
                        .map(|s| s.parse().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0; n];
            reader.read_exact(&mut body).unwrap();
            requests.push((headers, body));
            let status = status(requests.len());
            write!(socket,"HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",content.len()).unwrap();
        }
        requests
    });
    (url, worker)
}

fn rpc(value: Value) -> (&'static str, String) {
    ("application/json",json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":value.to_string()}]}}).to_string())
}

#[test]
fn dynamic_registry_and_taxonomy_without_rebuild() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let new = "demand.studio.residency";
    sync(dir, manifest(vec![]), 0);
    assert_eq!(run(dir, &["actions", "discover"], 0)["actions"], json!([]));
    let mut editor = action("demand.editor.freecut.patch", "medium");
    editor["editorKind"] = json!("freecut");
    editor["interactiveOp"] = json!("patch");
    let mut m = manifest(vec![
        action(new, "low"),
        action("demand.studio.publish", "irreversible_approval_required"),
        editor,
    ]);
    let sha = format!("{:x}", Sha256::digest(m.to_string()));
    m["manifestSha256"] = json!(sha);
    let (server,worker)=mock(vec![
        ("application/json",m.to_string()),
        rpc(json!({"id":"new-activity"})),
        rpc(json!({"kind":"sector_vertical","items":[{"code":"performing_arts"}]})),
        rpc(json!({"kind":"program_track","items":[{"code":"artist_residency"}]})),
        rpc(json!({"id":"approved"})),
        rpc(json!({"revision":4})),
        ("text/event-stream",": ping\r\n\r\nevent: message\r\ndata: {\"method\":\"editor/revision_updated\"}\r\n\r\n".into()),
    ]);
    let status = run(
        dir,
        &[
            "sync",
            "--server",
            &server,
            "--role",
            "demand",
            "--company",
            "studio-1",
        ],
        0,
    );
    assert_eq!(status["manifestSha256"], sha);
    assert_eq!(run(dir, &["status"], 0)["company"], "studio-1");
    let found = run(
        dir,
        &[
            "actions",
            "discover",
            "--domain",
            "studio",
            "--query",
            "Residency",
        ],
        0,
    );
    assert_eq!(found["actions"][0]["id"], new);
    assert_eq!(found["actions"].as_array().unwrap().len(), 1);
    let data = json!({"vertical":"performing_arts","track":"artist_residency"});
    assert_eq!(
        run(
            dir,
            &["actions", "run", new, "--input-json", &data.to_string()],
            0
        )["id"],
        "new-activity"
    );
    for (kind, code) in [
        ("sector_vertical", "performing_arts"),
        ("program_track", "artist_residency"),
    ] {
        assert_eq!(
            run(dir, &["taxonomy", "list", kind], 0)["items"][0]["code"],
            code
        );
    }
    assert_eq!(
        run(
            dir,
            &[
                "actions",
                "run",
                "studio.publish",
                "--input-json",
                "{}",
                "--confirm-token",
                "explicit"
            ],
            0
        )["id"],
        "approved"
    );
    assert_eq!(
        run(
            dir,
            &[
                "editor",
                "patch",
                "--kind",
                "freecut",
                "--resource-id",
                "doc"
            ],
            1
        )["error"],
        "REVISION_REQUIRED"
    );
    assert_eq!(
        run(
            dir,
            &[
                "editor",
                "patch",
                "--kind",
                "freecut",
                "--resource-id",
                "doc",
                "--changes",
                r#"[{"text":"scene"}]"#,
                "--base-revision",
                "3"
            ],
            0
        )["revision"],
        4
    );
    let watch = gearup(dir).args(["watch", "--json"]).output().unwrap();
    assert_eq!(watch.status.code(), Some(1));
    let lines: Vec<Value> = serde_json::Deserializer::from_slice(&watch.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(lines[0]["method"], "editor/revision_updated");
    assert_eq!(lines[1]["error"], "SSE_CLOSED");
    let requests = worker.join().unwrap();
    assert!(requests[0].0.starts_with("GET /mcp/demand/manifest "));
    assert!(requests[6].0.starts_with("GET /mcp/demand "));
    for (headers, _) in &requests {
        assert!(headers.contains("gearup_active_tenant=studio-1"));
    }
    let params: Vec<Value> = requests[1..6]
        .iter()
        .map(|(headers, body)| {
            assert!(headers.starts_with("POST /mcp/demand "));
            let v: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(v["method"], "tools/call");
            v["params"].clone()
        })
        .collect();
    assert_eq!(
        params[0],
        json!({"name":"gearup.run_action","arguments":{"actionId":new,"input":data}})
    );
    assert_eq!(params[1]["name"], "catalog.list_taxonomies");
    assert_eq!(params[2]["arguments"]["kind"], "program_track");
    assert_eq!(params[3]["arguments"]["userApproved"], true);
    assert_eq!(params[3]["arguments"]["confirmToken"], "explicit");
    assert_eq!(params[4]["arguments"]["baseRevision"], 3);
    assert!(
        !fs::read_to_string(dir.join("session.json"))
            .unwrap()
            .contains("explicit")
    );
}

#[test]
fn no_closed_taxonomy_in_rust_sources() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap().to_lowercase();
        for forbidden in [
            "enum sector",
            "enum industry",
            "enum programtrack",
            "enum vertical",
            "manufacturing",
            "equipment_only",
            "direct_loan",
            "performing_arts",
            "artist_residency",
            "consulting",
            "market_expansion",
        ] {
            assert!(!text.contains(forbidden), "{path:?}: {forbidden}");
        }
    }
}

#[tokio::test]
async fn presigned_transfers_are_separate_from_gateway() {
    use gearup_mcp_cli::remote_bridge::{download, upload};
    let (server, worker) = mock(vec![
        ("text/plain", String::new()),
        ("text/plain", "payload".into()),
    ]);
    let url = format!("{server}/object?signature=mock");
    upload(&server, &url, b"payload".to_vec()).await.unwrap();
    assert_eq!(download(&server, &url).await.unwrap(), b"payload");
    let req = worker.join().unwrap();
    assert!(req[0].0.starts_with("PUT /object?signature=mock "));
    assert_eq!(req[0].1, b"payload");
    assert!(req[1].0.starts_with("GET /object?signature=mock "));
    for (headers, _) in req {
        assert!(!headers.to_lowercase().contains("authorization:"));
    }
}

#[test]
fn repl_and_concurrent_writers() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("m.json"), manifest(vec![]).to_string()).unwrap();
    let mut child = gearup(dir)
        .args(["repl", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"sync --server http://localhost --role demand --manifest-file m.json\nmedia split-plan --input-json '{\"cutRatios\":[0.4]}'\nstatus\nexit\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines[1]["result"][0]["bbox"]["h"], 0.4);
    assert_eq!(lines[2]["role"], "demand");
    let mut children: Vec<_> = (0..6)
        .map(|n| {
            gearup(dir)
                .args([
                    "sync",
                    "--server",
                    "http://localhost",
                    "--role",
                    "demand",
                    "--manifest-file",
                    "m.json",
                    "--company",
                    &n.to_string(),
                ])
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in &mut children {
        assert!(child.wait().unwrap().success());
    }
    assert!(run(dir, &["status"], 0)["company"].is_string());
}

#[tokio::test]
async fn streamable_http_initialize_list_call_and_role_binding() {
    let tmp = tempdir().unwrap();
    sync(tmp.path(), manifest(vec![action("demand.only", "read")]), 0);
    let mut child = gearup(tmp.path())
        .args(["mcp", "--role", "admin", "--transport", "http"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
    let url = stderr.next().unwrap().unwrap();
    let bearer = stderr.next().unwrap().unwrap();
    let secret = bearer.strip_prefix("Authorization: Bearer ").unwrap();
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
    let client = reqwest::Client::new();
    let post = |payload: Value| {
        client
            .post(&url)
            .bearer_auth(secret)
            .timeout(Duration::from_secs(8))
            .header("accept", "application/json, text/event-stream")
            .json(&payload)
    };
    let response = post(initialize()).send().await.unwrap();
    let status = response.status();
    let session = response.headers().get("mcp-session-id").cloned();
    let body = response.text().await.unwrap();
    let mut replies = vec![];
    if let Some(id) = session {
        for payload in [
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gearup.discover_actions","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"media.split_plan","arguments":{"cutRatios":[0.5]}}}),
        ] {
            let res = post(payload)
                .header("mcp-session-id", &id)
                .header("mcp-protocol-version", "2025-03-26")
                .send()
                .await
                .unwrap();
            replies.push(res.text().await.unwrap());
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(status.is_success(), "{status} {body}");
    assert!(
        body.contains("protocolVersion") && body.contains("capabilities"),
        "{body}"
    );
    assert_eq!(replies.len(), 4, "{body}");
    assert!(replies[1].contains("gearup.run_action"), "{replies:?}");
    assert!(
        replies[2].contains("CROSS_ROLE_FORBIDDEN") && !replies[2].contains("demand.only"),
        "{replies:?}"
    );
    assert!(replies[3].contains("segmentCount"), "{replies:?}");
}

#[tokio::test]
async fn http_auth_precedes_forwarding_and_preserves_tool_errors() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (server, worker) = mock_with(
        vec![
            signed(manifest(vec![action("demand.only", "read")])),
            gateway_error("EDITOR_REVISION_CONFLICT"),
        ],
        |n| if n == 1 { "200 OK" } else { "409 Conflict" },
    );
    run(dir, &["sync", "--server", &server, "--role", "demand"], 0);
    let mut child = gearup(dir)
        .env("GEARUP_TOKEN", "gateway-fixture")
        .env("GEARUP_TOKEN_ORIGIN", &server)
        .env("GEARUP_MCP_HTTP_SECRET", "local-fixture")
        .args(["mcp", "--role", "demand", "--transport", "http"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let url = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .next()
        .unwrap()
        .unwrap();
    let client = reqwest::Client::new();
    let post = |payload: Value| {
        client
            .post(&url)
            .timeout(Duration::from_secs(8))
            .header("accept", "application/json, text/event-stream")
            .json(&payload)
    };
    let init = post(initialize())
        .bearer_auth("local-fixture")
        .send()
        .await
        .unwrap();
    let id = init.headers()["mcp-session-id"].clone();
    init.text().await.unwrap();
    let request = |payload| {
        post(payload)
            .header("mcp-session-id", &id)
            .header("mcp-protocol-version", "2025-03-26")
    };
    request(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .bearer_auth("local-fixture")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let call = || {
        request(
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gearup.run_action","arguments":{"actionId":"demand.only","input":{}}}}),
        )
    };
    for req in [
        post(initialize()),
        call(),
        call().bearer_auth("wrong-fixture"),
        client.get(&url),
        client.delete(&url),
    ] {
        assert_eq!(req.send().await.unwrap().status(), 401);
    }
    let text = call()
        .bearer_auth("local-fixture")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let reply: Value = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .find_map(|s| serde_json::from_str(s).ok())
        .unwrap();
    assert_eq!(reply["result"]["isError"], true, "{text}");
    let error = &reply["result"]["structuredContent"];
    assert_eq!(error["error"], "EDITOR_REVISION_CONFLICT");
    assert_eq!(error["data"], json!({"revision":39,"etag":"abc"}));
    let requests = worker.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[1]
            .0
            .contains("authorization: Bearer gateway-fixture")
    );
    assert!(!requests[1].0.contains("local-fixture"));
}

fn gearup(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gearup"));
    cmd.current_dir(dir)
        .env("GEARUP_SESSION_FILE", dir.join("session.json"))
        .env_remove("GEARUP_TOKEN")
        .env_remove("GEARUP_TOKEN_ORIGIN")
        .env_remove("GEARUP_MCP_HTTP_SECRET");
    cmd
}

fn run(dir: &Path, args: &[&str], code: i32) -> Value {
    let output = gearup(dir).args(args).arg("--json").output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn action(id: &str, risk: &str) -> Value {
    json!({"role":"demand","id":id,"domain":"studio","title":"Community Studio",
        "description":"Local arts","companySwitchRequired":false,"delegatedWorkspaceRequired":false,
        "mutationRisk":risk,"byoAgentPhase":"deterministic_infra","editorKind":null,
        "interactiveOp":null,"apiRoute":"POST /api/mcp/studio","binding":"gateway_contract",
        "localEngineCapability":null,"inputSchema":{"type":"object"},"outputSchema":{"type":"object"}})
}

fn manifest(actions: Vec<Value>) -> Value {
    json!({"role":"demand","byoAgentPhases":["context_fetch","agent_local","validate_save"],"actions":actions})
}

fn sync(dir: &Path, value: Value, code: i32) -> Value {
    fs::write(dir.join("manifest.json"), value.to_string()).unwrap();
    run(
        dir,
        &[
            "sync",
            "--server",
            "http://127.0.0.1:1",
            "--role",
            "demand",
            "--manifest-file",
            "manifest.json",
        ],
        code,
    )
}

#[test]
fn role_approval_and_cache_integrity_fail_closed() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    assert!(run(dir, &["status"], 0)["role"].is_null());
    let m = manifest(vec![action(
        "demand.studio.publish",
        "irreversible_approval_required",
    )]);
    sync(dir, m.clone(), 0);
    for (id, reason) in [
        ("supplier.foo", "CROSS_ROLE_FORBIDDEN"),
        ("admin.foo", "CROSS_ROLE_FORBIDDEN"),
        ("supporter.foo", "CROSS_ROLE_FORBIDDEN"),
        ("demand.studio.publish", "APPROVAL_REQUIRED"),
        ("demand.unknown", "UNKNOWN_ACTION"),
    ] {
        assert_eq!(
            run(dir, &["actions", "run", id, "--input-json", "{}"], 1)["error"],
            reason
        );
    }
    let mut corrupt = m.clone();
    corrupt["manifestSha256"] = json!("bad");
    assert_eq!(sync(dir, corrupt, 1)["error"], "MANIFEST_SHA256_MISMATCH");
    assert_eq!(
        sync(dir, manifest(vec![action("admin.foo", "read")]), 1)["error"],
        "CROSS_ROLE_FORBIDDEN"
    );
    assert_eq!(run(dir, &["status"], 0)["role"], "demand");
    let path = dir.join("session.json");
    fs::write(
        &path,
        fs::read_to_string(&path)
            .unwrap()
            .replace("Community", "Corrupt"),
    )
    .unwrap();
    assert_eq!(
        run(dir, &["actions", "discover"], 1)["error"],
        "MANIFEST_SHA256_MISMATCH"
    );
}

#[test]
fn in_process_engines_and_cli_errors() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let split = run(
        dir,
        &[
            "media",
            "split-plan",
            "--input-json",
            r#"{"cutRatios":[0.5]}"#,
        ],
        0,
    );
    assert_eq!(split["result"][1]["bbox"]["y"], 0.5);
    let mut zip = zip::ZipWriter::new(fs::File::create(dir.join("one.pptx")).unwrap());
    zip.start_file(
        "ppt/slides/slide1.xml",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(b"<a:p><a:t>Hello</a:t></a:p>").unwrap();
    zip.finish().unwrap();
    let ppt = run(dir, &["ooxml", "pptx-inspect", "--input", "one.pptx"], 0);
    assert_eq!(
        ppt["result"]["slides"][0]["slide"]["runs"][0]["text"],
        "Hello"
    );
    let plan = json!({"schemaVersion":2,"floorLevel":"1F","floorLabel":"Hall","unit":"mm",
        "boundary":{"logicalId":"b","polygonMm":[[0,0],[100,0],[100,100],[0,100],[0,0]]},"objects":[]});
    fs::write(dir.join("plan.json"), plan.to_string()).unwrap();
    assert_eq!(run(dir,&["floorplan","validate","--input","plan.json"],0)["result"]["geometry_sha256"].as_str().unwrap().len(),64);
    fs::write(dir.join("bad.html"), "<script>alert(1)</script>").unwrap();
    assert_eq!(
        run(
            dir,
            &[
                "landing", "validate", "--kind", "html", "--input", "bad.html"
            ],
            1
        )["ok"],
        false
    );
    assert_eq!(run(dir, &["media", "unknown"], 2)["ok"], false);
}

#[test]
fn stdio_initialize_list_call() {
    let tmp = tempdir().unwrap();
    sync(
        tmp.path(),
        manifest(vec![action(
            "demand.studio.publish",
            "irreversible_approval_required",
        )]),
        0,
    );
    let mut child = gearup(tmp.path())
        .args(["mcp", "--transport", "stdio", "--role", "demand"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut tx = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut call = |request: Value| {
        writeln!(tx, "{request}").unwrap();
        if request["id"].is_null() {
            return Value::Null;
        }
        let v: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(v["id"], request["id"], "{v}");
        assert!(v["error"].is_null(), "{v}");
        v["result"].clone()
    };
    let init = call(initialize());
    assert!(init["capabilities"]["tools"].is_object());
    assert_eq!(init["serverInfo"]["name"], "gearup");
    assert_eq!(init["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    call(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    let list = call(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}));
    let tools = list["tools"].as_array().unwrap();
    for tool in gearup_mcp_cli::local_engines::TOOLS {
        assert!(tools.iter().any(|t| t["name"] == tool.name));
        assert!(
            gearup(tmp.path())
                .args([tool.group(), &tool.command(), "--help"])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    for name in [
        "gearup.discover_actions",
        "gearup.run_action",
        "catalog.list_taxonomies",
        "editor.open",
        "editor.inspect",
        "editor.patch",
        "media.split_plan",
        "ooxml.hwpx_patch",
        "floorplan.render_png",
        "landing.validate",
    ] {
        assert!(tools.iter().any(|t| t["name"] == name), "{name}");
    }
    let out = call(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"media.split_plan","arguments":{"cutRatios":[0.5]}}}),
    );
    assert_eq!(
        out["structuredContent"]["result"][1]["bbox"]["y"], 0.5,
        "{out}"
    );
    for (args, expected) in [
        (
            json!({"actionId":"admin.studio.read","input":{}}),
            "CROSS_ROLE_FORBIDDEN",
        ),
        (
            json!({"actionId":"demand.studio.publish","input":{},"confirmToken":"token"}),
            "APPROVAL_REQUIRED",
        ),
        (
            json!({"actionId":"demand.studio.publish","input":{},"userApproved":true}),
            "APPROVAL_REQUIRED",
        ),
    ] {
        let denied = call(
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gearup.run_action","arguments":args}}),
        );
        assert_eq!(denied["isError"], true);
        assert_eq!(denied["structuredContent"]["error"], expected);
    }
    drop(tx);
    assert!(child.wait().unwrap().success());
}

#[test]
fn network_digest_required_and_mismatch_rejected() {
    let tmp = tempdir().unwrap();
    let mut m = manifest(vec![]);
    let missing = m.to_string();
    m["manifestSha256"] = json!("bad");
    let (server, worker) = mock(vec![
        ("application/json", missing),
        ("application/json", m.to_string()),
    ]);
    for reason in ["MANIFEST_SHA256_REQUIRED", "MANIFEST_SHA256_MISMATCH"] {
        assert_eq!(
            run(
                tmp.path(),
                &["sync", "--server", &server, "--role", "demand"],
                1
            )["error"],
            reason
        );
    }
    worker.join().unwrap();
    assert!(!tmp.path().join("session.json").exists());
}

#[test]
fn delegated_scope_and_lane_diagnostics() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut a = action("supporter.detail.upload_asset", "low");
    a["role"] = json!("supporter");
    a["supporterLaneScope"] = json!("association_head");
    a["delegatedWorkspaceRequired"] = json!(true);
    let mut m = manifest(vec![a]);
    m["role"] = json!("supporter");
    fs::write(dir.join("m.json"), m.to_string()).unwrap();
    let (server, worker) = mock(vec![signed(m), rpc(json!({"ok":true}))]);
    let base = ["sync", "--server", &server, "--role", "supporter"];
    let exec = [
        "actions",
        "run",
        "detail.upload_asset",
        "--input-json",
        "{}",
    ];
    for (extra, reason, flag) in [
        (vec![], "SUPPORTER_LANE_REQUIRED", "--lane"),
        (
            vec!["--lane", "association_head"],
            "DELEGATED_WORKSPACE_REQUIRED",
            "--delegated-workspace",
        ),
    ] {
        run(
            dir,
            &[&base[..], &["--manifest-file", "m.json"], &extra].concat(),
            0,
        );
        let e = run(dir, &exec, 1);
        assert_eq!(e["error"], reason);
        assert!(e["detail"].as_str().unwrap().contains(flag));
    }
    assert_eq!(
        run(
            dir,
            &[&base[..], &["--delegated-workspace", "a;b"]].concat(),
            1
        )["error"],
        "INVALID_SCOPE"
    );
    run(
        dir,
        &[
            &base[..],
            &[
                "--lane",
                "association_head",
                "--lane-id",
                "A1",
                "--delegated-workspace",
                "W-2",
            ],
        ]
        .concat(),
        0,
    );
    assert_eq!(run(dir, &["status"], 0)["delegatedWorkspace"], "W-2");
    run(dir, &exec, 0);
    for (headers, _) in worker.join().unwrap() {
        assert!(headers.contains("x-delegated-workspace-id: W-2"));
        assert!(headers.contains("gearup_mcp_lane=association_head:A1"));
    }
}

#[test]
fn settlement_lane_discovery_and_dispatch() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let id = "supporter.engagements.settlement";
    let mut settlement = action(id, "irreversible_approval_required");
    settlement["apiRoute"] = json!("POST /api/supporter/payout/request");
    settlement["role"] = json!("supporter");
    settlement["supporterLaneScope"] = json!("head_or_individual_business");
    let mut m = manifest(vec![settlement]);
    m["role"] = json!("supporter");
    fs::write(dir.join("m.json"), m.to_string()).unwrap();
    let (server, worker) = mock(vec![rpc(json!({"ok":true})), rpc(json!({"ok":true}))]);
    for (lane, allowed) in [
        (Some("association_head"), true),
        (Some("individual_or_business"), true),
        (Some("association_member"), false),
        (None, false),
    ] {
        let mut args = vec![
            "sync",
            "--server",
            &server,
            "--role",
            "supporter",
            "--manifest-file",
            "m.json",
        ];
        if let Some(lane) = lane {
            args.extend(["--lane", lane, "--lane-id", "S1"]);
        }
        run(dir, &args, 0);
        let found = run(dir, &["actions", "discover"], 0);
        assert_eq!(
            found["actions"].as_array().unwrap().len(),
            usize::from(allowed)
        );
        let result = run(
            dir,
            &[
                "actions",
                "run",
                id,
                "--input-json",
                r#"{"targetKind":"personal_ledger","targetId":1}"#,
                "--confirm-token",
                "explicit",
            ],
            i32::from(!allowed),
        );
        if allowed {
            assert_eq!(found["actions"][0]["id"], id);
            assert_eq!(result["ok"], true);
        } else {
            assert_eq!(result["error"], "SUPPORTER_LANE_REQUIRED");
            assert!(result["detail"].as_str().unwrap().contains("--lane"));
        }
    }
    for ((headers, body), lane) in worker
        .join()
        .unwrap()
        .iter()
        .zip(["association_head", "individual_or_business"])
    {
        assert!(headers.contains(&format!("gearup_mcp_lane={lane}:S1")));
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap()["params"]["arguments"]["actionId"],
            id
        );
    }
}

#[test]
fn stale_company_switch_cannot_overwrite_new_session() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let other = dir.to_owned();
    let (server, worker) = mock_with(
        vec![rpc(json!({"id":"new"})), signed(manifest(vec![]))],
        move |n| {
            if n == 2 {
                let mut admin = manifest(vec![]);
                admin["role"] = json!("admin");
                fs::write(other.join("admin.json"), admin.to_string()).unwrap();
                run(
                    &other,
                    &[
                        "sync",
                        "--role",
                        "admin",
                        "--server",
                        "https://example.org",
                        "--manifest-file",
                        "admin.json",
                    ],
                    0,
                );
            }
            "200 OK"
        },
    );
    fs::write(
        dir.join("initial.json"),
        manifest(vec![action("demand.company.switch", "low")]).to_string(),
    )
    .unwrap();
    run(
        dir,
        &[
            "sync",
            "--server",
            &server,
            "--role",
            "demand",
            "--manifest-file",
            "initial.json",
        ],
        0,
    );
    assert_eq!(
        run(
            dir,
            &["actions", "run", "company.switch", "--input-json", "{}"],
            1
        )["error"],
        "SESSION_CHANGED"
    );
    worker.join().unwrap();
    let status = run(dir, &["status"], 0);
    assert_eq!(status["role"], "admin");
    assert_eq!(status["server"], "https://example.org");
}

#[test]
fn token_requires_matching_origin_before_connecting() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let first = gearup(dir)
        .env("GEARUP_TOKEN", "fixture")
        .args(["sync", "--server", &server, "--role", "demand", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&first.stdout).unwrap()["error"],
        "TOKEN_ORIGIN_REQUIRED"
    );
    let (allowed, worker) = mock(vec![signed(manifest(vec![])), rpc(json!({"ok": true}))]);
    let result = gearup(dir)
        .env("GEARUP_TOKEN", "fixture")
        .env("GEARUP_TOKEN_ORIGIN", &allowed)
        .args(["sync", "--server", &allowed, "--role", "demand"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let reused = gearup(dir)
        .env("GEARUP_TOKEN", "fixture")
        .args(["taxonomy", "list", "sector_vertical"])
        .output()
        .unwrap();
    assert!(reused.status.success(), "{reused:?}");
    for (headers, _) in worker.join().unwrap() {
        assert!(headers.contains("authorization: Bearer fixture"));
    }
    let (other, worker) = mock(vec![signed(manifest(vec![]))]);
    run(dir, &["sync", "--server", &other, "--role", "demand"], 0);
    assert!(!worker.join().unwrap()[0].0.contains("authorization:"));
    let saved: Value =
        serde_json::from_slice(&fs::read(dir.join("session.json")).unwrap()).unwrap();
    assert_eq!(saved["tokenOrigin"], allowed);
    sync(dir, manifest(vec![]), 0);
    for origin in [
        None,
        Some("http://127.0.0.1:1"),
        Some(&server.replacen("http:", "https:", 1)),
        Some(&server.replace("127.0.0.1", "localhost")),
    ] {
        let mut cmd = gearup(dir);
        if let Some(origin) = origin {
            cmd.env("GEARUP_TOKEN_ORIGIN", origin);
        }
        let out = cmd
            .env("GEARUP_TOKEN", "fixture")
            .args(["sync", "--server", &server, "--role", "demand", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["error"],
            "TOKEN_ORIGIN_MISMATCH"
        );
    }
    run(
        dir,
        &[
            "sync",
            "--server",
            &server,
            "--role",
            "demand",
            "--manifest-file",
            "manifest.json",
        ],
        0,
    );
    for args in [vec!["taxonomy", "list", "sector_vertical"], vec!["watch"]] {
        let out = gearup(dir)
            .env("GEARUP_TOKEN", "fixture")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["error"],
            "TOKEN_ORIGIN_MISMATCH"
        );
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn assert_origin_required(dir: &Path, args: &[&str]) {
    let out = gearup(dir)
        .env("GEARUP_TOKEN", "fixture")
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["error"],
        "TOKEN_ORIGIN_REQUIRED"
    );
}

#[test]
fn anonymous_and_file_sync_never_authorize_tokens() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let (server, worker) = mock(vec![signed(manifest(vec![]))]);
    let args = ["sync", "--server", &server, "--role", "demand"];
    run(dir, &args, 0);
    assert!(!worker.join().unwrap()[0].0.contains("authorization:"));
    let cache = dir.join("session.json");
    let read = || serde_json::from_slice::<Value>(&fs::read(&cache).unwrap()).unwrap();
    assert!(read()["tokenOrigin"].is_null());
    assert_origin_required(dir, &["taxonomy", "list", "sector_vertical"]);
    assert_origin_required(dir, &args);
    fs::write(dir.join("m.json"), manifest(vec![]).to_string()).unwrap();
    let file_args = [&args[..], &["--manifest-file", "m.json"]].concat();
    run(dir, &file_args, 0);
    assert!(read()["tokenOrigin"].is_null());
    assert_origin_required(dir, &file_args);
    let result = gearup(dir)
        .env("GEARUP_TOKEN", "fixture")
        .env("GEARUP_TOKEN_ORIGIN", &server)
        .args(&file_args)
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(read()["tokenOrigin"].is_null());
    let mut legacy = read();
    legacy.as_object_mut().unwrap().remove("tokenOrigin");
    fs::write(cache, legacy.to_string()).unwrap();
    assert_origin_required(dir, &["watch"]);
}

#[test]
fn sync_replaces_invalid_cache_without_trusting_it() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cache = dir.join("session.json");
    let (server, worker) = mock(vec![signed(manifest(vec![])), signed(manifest(vec![]))]);
    let args = ["sync", "--server", &server, "--role", "demand"];
    let mut old = manifest(vec![]);
    old["byoAgentPhases"] = json!(["old_phase"]);
    let outdated = json!({"server":server, "role":"demand", "scope":{}, "tokenOrigin":server,
        "manifest":{"sha256":format!("{:x}", Sha256::digest(old.to_string())), "document":old}});
    for (bad, error) in [
        ("{".to_owned(), "INVALID_SESSION"),
        (outdated.to_string(), "INVALID_MANIFEST_PHASES"),
    ] {
        fs::write(&cache, &bad).unwrap();
        assert_eq!(run(dir, &["status"], 1)["error"], error);
        assert_origin_required(dir, &args);
        assert_eq!(fs::read_to_string(&cache).unwrap(), bad);
        run(dir, &args, 0);
        assert_eq!(run(dir, &["status"], 0)["server"], server);
        assert_origin_required(dir, &args);
        fs::write(&cache, bad).unwrap();
        sync(dir, manifest(vec![]), 0);
        assert_eq!(run(dir, &["status"], 0)["role"], "demand");
    }
    worker.join().unwrap();
}

#[test]
#[cfg(unix)]
fn sync_replaces_unreadable_file_in_writable_directory() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cache = dir.join("session.json");
    fs::write(&cache, "{").unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o000)).unwrap();
    let (server, worker) = mock(vec![signed(manifest(vec![]))]);
    let args = ["sync", "--server", &server, "--role", "demand"];
    assert_origin_required(dir, &args);
    run(dir, &args, 0);
    worker.join().unwrap();
    assert_eq!(run(dir, &["status"], 0)["server"], server);
}

#[test]
fn sync_checks_raw_cache_bytes_even_when_invalid() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cache = dir.join("session.json");
    fs::write(&cache, "{").unwrap();
    let changed = cache.clone();
    let (server, worker) = mock_with(vec![signed(manifest(vec![]))], move |_| {
        fs::write(&changed, "[").unwrap();
        "200 OK"
    });
    let result = run(dir, &["sync", "--server", &server, "--role", "demand"], 1);
    assert_eq!(result["error"], "SESSION_CHANGED");
    worker.join().unwrap();
    assert_eq!(fs::read_to_string(cache).unwrap(), "[");
}

fn gateway_error(message: &str) -> (&'static str, String) {
    ("application/json", json!({"jsonrpc":"2.0","id":1,"error":{"code":-32009,"message":message,"data":{"revision":39,"etag":"abc"}}}).to_string())
}

#[test]
fn tool_response_allows_hwpx_envelope_and_enforces_caps() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mib = 1024 * 1024;
    let envelope = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{{"ok":true}},"content":[{{"type":"text","text":"{}"}}]}}}}"#,
        "A".repeat(64 * mib)
    );
    let (server, worker) = mock(vec![
        signed(manifest(vec![])),
        ("application/json", envelope),
        ("application/json", " ".repeat(68 * mib + 1)),
        ("application/json", " ".repeat(8 * mib + 1)),
    ]);
    let args = ["sync", "--server", &server, "--role", "demand"];
    run(dir, &args, 0);
    let call = ["taxonomy", "list", "sector_vertical"];
    assert_eq!(run(dir, &call, 0)["ok"], true);
    assert_eq!(run(dir, &call, 1)["error"], "RESPONSE_TOO_LARGE");
    assert_eq!(run(dir, &args, 1)["error"], "RESPONSE_TOO_LARGE");
    worker.join().unwrap();
}

#[test]
fn gateway_reasons_conflict_data_and_large_tool_results() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut editor = action("demand.editor.freecut.inspect", "read");
    editor["editorKind"] = json!("freecut");
    editor["interactiveOp"] = json!("inspect");
    let reasons = [
        "EDITOR_REVISION_CONFLICT",
        "MCP_APPROVAL_REQUIRED",
        "MCP_KCP_REQUIRED",
        "EDITOR_REVISION_CONFLICT",
    ];
    let mut replies = vec![signed(manifest(vec![editor]))];
    replies.extend(reasons.map(gateway_error));
    let size = 9 * 1024 * 1024;
    replies.push(rpc(json!({"bytesBase64":"a".repeat(size)})));
    replies.push((
        "text/event-stream",
        format!(
            "data: {}\n\n",
            rpc(json!({"bytesBase64":"b".repeat(size)})).1
        ),
    ));
    let (server, worker) = mock_with(replies, |n| match n {
        2 => "409 Conflict",
        3 | 4 => "403 Forbidden",
        _ => "200 OK",
    });
    run(dir, &["sync", "--server", &server, "--role", "demand"], 0);
    let args = [
        "editor",
        "inspect",
        "--kind",
        "freecut",
        "--resource-id",
        "one",
    ];
    for reason in reasons {
        let error = run(dir, &args, 1);
        assert_eq!(error["error"], reason);
        assert_eq!(error["message"], reason);
        assert_eq!(error["code"], -32009);
        assert_eq!(error["data"], json!({"revision":39,"etag":"abc"}));
    }
    for byte in *b"ab" {
        let reply = run(dir, &args, 0);
        let payload = reply["bytesBase64"].as_str().unwrap();
        assert_eq!(payload.len(), size);
        assert_eq!(payload.as_bytes()[0], byte);
    }
    worker.join().unwrap();
}

#[test]
fn watch_reports_empty_close_and_bounded_retries() {
    let tmp = tempdir().unwrap();
    let (server, worker) = mock(vec![
        signed(manifest(vec![])),
        ("text/event-stream", String::new()),
        ("text/event-stream", String::new()),
    ]);
    run(
        tmp.path(),
        &["sync", "--server", &server, "--role", "demand"],
        0,
    );
    assert_eq!(
        run(tmp.path(), &["watch", "--max-reconnects", "1"], 1)["error"],
        "SSE_CLOSED"
    );
    assert_eq!(worker.join().unwrap().len(), 3);
}

#[test]
fn errors_use_stderr_and_json_keeps_clap_details() {
    let tmp = tempdir().unwrap();
    for (args, code, reason) in [
        (vec!["status", "--bogus"], 2, "--bogus"),
        (vec!["actions", "discover"], 1, "SYNC_REQUIRED"),
    ] {
        for compact in [false, true] {
            let mut cmd = gearup(tmp.path());
            if compact {
                cmd.arg("--json");
            }
            let out = cmd.args(&args).output().unwrap();
            assert_eq!(out.status.code(), Some(code));
            let diag = String::from_utf8(out.stderr).unwrap();
            assert!(diag.contains(reason), "{diag}");
            if compact {
                assert_eq!(diag.lines().count(), 1);
                let error: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(error["ok"], false);
                if code == 2 {
                    assert!(error["detail"].as_str().unwrap().contains(reason));
                }
            } else {
                assert!(out.stdout.is_empty());
            }
        }
    }
}

fn initialize() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"surface","version":"1"}}})
}

/// The checks of a doctor report by their name.
fn doctor(command: &mut Command, args: &[&str], code: i32) -> Value {
    let out = command
        .env_remove("GEARUP_SERVER")
        .env_remove("GEARUP_CREDENTIALS_FILE")
        .args(["doctor", "--json"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    let text = [&out.stdout[..], &out.stderr[..]].concat();
    let text = String::from_utf8_lossy(&text);
    for secret in [
        "fixture-secret",
        "access-secret",
        "refresh-secret",
        "Bearer",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks = report["checks"].as_array().unwrap();
    let ids: Vec<_> = checks.iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "credentials",
            "token",
            "file_root",
            "session",
            "remote",
            "engines"
        ]
    );
    assert_eq!(report["ok"], code == 0);
    let mut by_id = json!({"status":report["status"]});
    for check in checks {
        let troubled = check["status"] == "warn" || check["status"] == "fail";
        assert!(!troubled || check["remediation"].is_string(), "{check}");
        by_id[check["id"].as_str().unwrap()] = check.clone();
    }
    by_id
}

/// Stores a login for `server` that ends at this second since 1970.
fn store_login(dir: &Path, server: &str, ends: u64, refresh: Option<&str>) {
    let path = dir.join("credentials.json");
    let login = json!({"loginId":"login-1","server":server,"origin":server,
        "tokenEndpoint":format!("{server}/token"),"clientId":"client",
        "accessToken":"access-secret","refreshToken":refresh,"expiresAtEpochSecs":ends});
    fs::write(&path, login.to_string()).unwrap();
    #[cfg(unix)]
    chmod(&path, 0o600);
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

const FAR: u64 = 32_503_680_000;

#[test]
fn doctor_offline_reports_each_problem() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join("root");
    fs::create_dir(&root).unwrap();

    // Nothing is set up yet. That is no fault, and looking creates no file.
    let report = doctor(&mut gearup(dir), &["--offline"], 0);
    assert_eq!(report["status"], "warn");
    for id in ["credentials", "token", "session"] {
        assert_eq!(report[id]["status"], "warn", "{id}");
    }
    assert_eq!(report["remote"]["status"], "skipped");
    assert_eq!(report["engines"]["status"], "pass", "{report}");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);

    sync(dir, manifest(vec![]), 0);
    let server = "http://127.0.0.1:1";
    let with_token = |origin: Option<&str>| {
        let mut cmd = gearup(dir);
        cmd.env("GEARUP_TOKEN", "fixture-secret")
            .env("GEARUP_FILE_ROOT", &root);
        if let Some(origin) = origin {
            cmd.env("GEARUP_TOKEN_ORIGIN", origin);
        }
        cmd
    };
    let report = doctor(&mut with_token(Some(server)), &["--offline"], 0);
    for id in ["credentials", "token", "file_root", "session"] {
        assert_eq!(report[id]["status"], "pass", "{report}");
    }
    assert!(report["session"]["details"]["manifestSha256"].is_string());
    for (origin, expected) in [
        (None, "TOKEN_ORIGIN_REQUIRED"),
        (Some("https://gearup.kr"), "TOKEN_ORIGIN_MISMATCH"),
        (Some("https://user:fixture-secret@gearup.kr"), "UNSAFE_URL"),
    ] {
        let report = doctor(&mut with_token(origin), &["--offline"], 1);
        assert_eq!(report["token"]["status"], "fail");
        assert_eq!(report["token"]["summary"], expected);
    }

    // The stored login, alone and next to GEARUP_TOKEN.
    for (ends, refresh, code, expected) in [
        (FAR, None, 0, "pass"),
        (1, Some("refresh-secret"), 0, "warn"),
        (1, None, 1, "fail"),
    ] {
        store_login(dir, server, ends, refresh);
        let report = doctor(&mut gearup(dir), &["--offline"], code);
        assert_eq!(report["credentials"]["status"], "pass");
        assert_eq!(report["token"]["status"], expected, "{report}");
        // It was synced before this login existed.
        assert_eq!(report["session"]["status"], "warn");
    }
    let report = doctor(&mut with_token(Some(server)), &["--offline"], 0);
    assert_eq!(report["token"]["status"], "warn");
    let report = doctor(
        gearup(dir).env("GEARUP_FILE_ROOT", dir.join("missing")),
        &["--offline"],
        1,
    );
    assert_eq!(report["file_root"]["summary"], "INVALID_FILE_ROOT");

    #[cfg(unix)]
    {
        store_login(dir, server, FAR, None);
        chmod(&dir.join("credentials.json"), 0o644);
        let report = doctor(&mut gearup(dir), &["--offline"], 1);
        assert_eq!(report["credentials"]["status"], "fail");
        assert_eq!(report["credentials"]["details"]["mode"], "0644");
    }
    fs::write(dir.join("credentials.json"), "access-secret").unwrap();
    #[cfg(unix)]
    chmod(&dir.join("credentials.json"), 0o600);
    let report = doctor(&mut gearup(dir), &["--offline"], 1);
    assert_eq!(report["credentials"]["summary"], "INVALID_CREDENTIALS");
    fs::remove_file(dir.join("credentials.json")).unwrap();

    // An edited manifest no longer has the digest that was saved with it.
    let path = dir.join("session.json");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replace("agent_local", "agent_locax")).unwrap();
    let report = doctor(&mut gearup(dir), &["--offline"], 1);
    assert_eq!(report["session"]["summary"], "MANIFEST_SHA256_MISMATCH");
}

#[test]
fn doctor_asks_the_server_without_changing_anything() {
    let who = |kcp: bool, roles: Value| {
        let body = json!({"sub":"s","kcpVerified":kcp,"defaultRole":null,
            "roleSelectionRequired":false,"roles":roles});
        ("application/json", body.to_string())
    };
    let company =
        json!([{"role":"demand","companies":[{"tenantId":"7","access":"owner","label":"A"}]}]);
    for (kcp, roles, code, expected) in [
        (true, company.clone(), 0, "pass"),
        (false, company, 0, "warn"),
        (true, json!([]), 1, "fail"),
    ] {
        let tmp = tempdir().unwrap();
        let (server, worker) = mock(vec![who(kcp, roles)]);
        store_login(tmp.path(), &server, FAR, None);
        let report = doctor(&mut gearup(tmp.path()), &["--server", &server], code);
        assert_eq!(report["remote"]["status"], expected, "{report}");
        let requests = worker.join().unwrap();
        let head = requests[0].0.to_lowercase();
        assert!(head.starts_with("get /api/mcp/whoami "), "{head}");
        assert!(head.contains("authorization: bearer access-secret"));
    }

    // An ended login is reported and not renewed, which would replace the file.
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let refused = vec![("application/json", "{}".to_owned())];
    let (server, worker) = mock_with(refused, |_| "401 Unauthorized");
    store_login(dir, &server, 1, Some("refresh-secret"));
    let before = fs::read(dir.join("credentials.json")).unwrap();
    let report = doctor(&mut gearup(dir), &["--server", &server], 0);
    assert_eq!(report["remote"]["status"], "warn", "{report}");
    assert_eq!(worker.join().unwrap().len(), 1);
    assert_eq!(fs::read(dir.join("credentials.json")).unwrap(), before);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);

    // The gateway's own words could repeat the token, so only its code is shown.
    let echo = json!({"error":{"code":-32001,"message":"Bearer access-secret","data":null}});
    let echo = vec![("application/json", echo.to_string())];
    let (server, worker) = mock_with(echo, |_| "403 Forbidden");
    store_login(dir, &server, FAR, None);
    let report = doctor(&mut gearup(dir), &["--server", &server], 1);
    assert_eq!(report["remote"]["summary"], "GATEWAY_ERROR (-32001)");
    worker.join().unwrap();

    // Nobody listens on this port.
    let report = doctor(&mut gearup(dir), &["--server", "http://127.0.0.1:1"], 1);
    assert_eq!(report["remote"]["summary"], "NETWORK_ERROR");
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn a_file_in_an_answer_is_verified_and_saved() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let pdf = b"%PDF-1.7 content";
    let answer = |change: Value| {
        let mut file = json!({"fileName":"../견적.pdf","mimeType":"application/pdf",
            "byteSize":pdf.len(),"sha256":digest(pdf),"contentBase64":STANDARD.encode(pdf)});
        for (key, value) in change.as_object().unwrap() {
            file[key] = value.clone();
        }
        rpc(file)
    };
    let other = "0".repeat(64);
    let (server, worker) = mock(vec![
        signed(manifest(vec![action("demand.studio.read", "read")])),
        answer(json!({})),
        answer(json!({"sha256":other})),
        answer(json!({"byteSize":3})),
        answer(json!({"contentBase64":"%%%"})),
        answer(json!({"sha256":null})),
        rpc(json!({"answer":42})),
        answer(json!({})),
    ]);
    run(dir, &["sync", "--server", &server, "--role", "demand"], 0);
    let save = |out: &str, code: i32| {
        let args = [
            "actions",
            "run",
            "demand.studio.read",
            "--input-json",
            "{}",
            "--out",
            out,
        ];
        run(dir, &args, code)
    };
    let names = || {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.starts_with("session.json"))
            .collect();
        names.sort();
        names
    };
    let saved = save("quote.pdf", 0);
    assert_eq!(fs::read(dir.join("quote.pdf")).unwrap(), pdf);
    assert!(saved["savedPath"].as_str().unwrap().ends_with("quote.pdf"));
    // The name from the server is only told, never used as a path.
    assert_eq!(saved["fileName"], "../견적.pdf");
    assert_eq!(saved["sha256"], digest(pdf));
    assert_eq!(saved["byteSize"], pdf.len());
    assert!(saved["contentBase64"].is_null());

    // A file that is already there survives a broken answer.
    fs::write(dir.join("quote.pdf"), "old").unwrap();
    for expected in [
        "FILE_SHA256_MISMATCH",
        "FILE_SIZE_MISMATCH",
        "INVALID_FILE_RESPONSE",
        "INVALID_FILE_RESPONSE",
    ] {
        assert_eq!(save("quote.pdf", 1)["error"], expected);
        assert_eq!(fs::read(dir.join("quote.pdf")).unwrap(), b"old");
        assert_eq!(names(), ["quote.pdf"]);
    }
    let none = save("none.pdf", 1);
    assert_eq!(none["error"], "NO_FILE_IN_RESPONSE");
    assert_eq!(none["result"]["answer"], 42);
    assert_eq!(names(), ["quote.pdf"]);

    // The rest is refused before anything is sent. The server has one answer left for the end.
    fs::create_dir_all(dir.join("root/inside")).unwrap();
    assert_eq!(save("root", 1)["error"], "OUTPUT_PATH_REFUSED");
    assert_eq!(
        save("missing/a.pdf", 1)["error"],
        "OUTPUT_DIRECTORY_MISSING"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("quote.pdf", dir.join("link")).unwrap();
        symlink("nothing", dir.join("dangling")).unwrap();
        symlink("..", dir.join("root/up")).unwrap();
        for link in ["link", "dangling"] {
            assert_eq!(save(link, 1)["error"], "OUTPUT_PATH_REFUSED");
        }
        assert!(!dir.join("nothing").exists());
        // A link further up is refused as well, also without GEARUP_FILE_ROOT.
        symlink("root", dir.join("linked")).unwrap();
        for path in ["linked/a.pdf", "linked/inside/a.pdf", "root/up/a.pdf"] {
            assert_eq!(save(path, 1)["error"], "OUTPUT_PATH_REFUSED", "{path}");
        }
        assert!(!dir.join("root/a.pdf").exists() && !dir.join("a.pdf").exists());
    }
    let confined = |out: &str, code: i32| {
        let output = gearup(dir)
            .env("GEARUP_FILE_ROOT", dir.join("root"))
            .args(["actions", "run", "demand.studio.read", "--input-json", "{}"])
            .args(["--json", "--out", out])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    for out in ["../a.pdf", "/tmp/a.pdf", "inside/../../a.pdf"] {
        assert_eq!(confined(out, 1)["error"], "PATH_OUTSIDE_ROOT");
    }
    #[cfg(unix)]
    assert_eq!(confined("up/a.pdf", 1)["error"], "PATH_OUTSIDE_ROOT");
    confined("inside/a.pdf", 0);
    assert_eq!(fs::read(dir.join("root/inside/a.pdf")).unwrap(), pdf);
    assert_eq!(worker.join().unwrap().len(), 8);
}

#[test]
fn local_files_are_attached_to_an_input() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut strict = action("demand.studio.strict", "low");
    strict["inputSchema"] = json!({"type":"object","properties":{"file":{"anyOf":[
        {"type":"object","properties":{"fileName":{},"mimeType":{},"contentBase64":{}},
            "additionalProperties":false}]}}});
    let (server, worker) = mock(vec![
        signed(manifest(vec![action("demand.studio.send", "low"), strict])),
        rpc(json!({"sent":true})),
        rpc(json!({"sent":true})),
        rpc(json!({"sent":true})),
    ]);
    run(dir, &["sync", "--server", &server, "--role", "demand"], 0);
    let png = STANDARD.decode(L_SHAPE).unwrap();
    fs::write(dir.join("plan=1.png"), &png).unwrap();
    fs::write(dir.join("memo.txt"), "메모").unwrap();
    fs::write(dir.join("empty.txt"), "").unwrap();
    fs::create_dir_all(dir.join("root")).unwrap();
    fs::write(dir.join("root/in.png"), &png).unwrap();
    const LIMIT: usize = 5 * 1024 * 1024;
    fs::write(dir.join("full.txt"), vec![b'a'; LIMIT]).unwrap();
    fs::write(dir.join("large.txt"), vec![b'a'; LIMIT + 1]).unwrap();
    let send = |id: &str, files: &[&str], code: i32| {
        let mut args = vec![
            "actions",
            "run",
            id,
            "--input-json",
            r#"{"note":"n","data":{"a":1}}"#,
        ];
        for file in files {
            args.extend(["--attach", file]);
        }
        run(dir, &args, code)
    };
    let id = "demand.studio.send";
    send(id, &["data.photo=plan=1.png", "files.0=memo.txt"], 0);
    send("demand.studio.strict", &["file=plan=1.png"], 0);
    send(id, &["file=full.txt"], 0);

    for (file, expected) in [
        ("file=large.txt", "ATTACHMENT_TOO_LARGE"),
        ("file=empty.txt", "ATTACHMENT_EMPTY"),
        ("file=missing.txt", "INPUT_OPEN_FAILED"),
        ("file=root", "ATTACHMENT_REFUSED"),
        ("file", "INVALID_ATTACHMENT"),
        ("file=", "INVALID_ATTACHMENT"),
        ("=memo.txt", "INVALID_ATTACHMENT_PATH"),
        ("__proto__.file=memo.txt", "INVALID_ATTACHMENT_PATH"),
        ("data..file=memo.txt", "INVALID_ATTACHMENT_PATH"),
        ("note.file=memo.txt", "INVALID_ATTACHMENT_PATH"),
        ("note=memo.txt", "ATTACHMENT_CONFLICT"),
    ] {
        assert_eq!(send(id, &[file], 1)["error"], expected, "{file}");
    }
    let twice = send(id, &["file=memo.txt", "file=memo.txt"], 1);
    assert_eq!(twice["error"], "ATTACHMENT_CONFLICT");
    let confined = |file: &str| {
        let output = gearup(dir)
            .env("GEARUP_FILE_ROOT", dir.join("root"))
            .args(["actions", "run", id, "--input-json", "{}", "--json"])
            .args(["--attach", &format!("file={file}")])
            .output()
            .unwrap();
        assert!(!output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["error"].clone()
    };
    assert_eq!(confined("../memo.txt"), "PATH_OUTSIDE_ROOT");
    assert_eq!(confined("/etc/passwd"), "PATH_OUTSIDE_ROOT");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("memo.txt", dir.join("link.txt")).unwrap();
        symlink("in.png", dir.join("root/link.png")).unwrap();
        let linked = send(id, &["file=link.txt"], 1);
        assert_eq!(linked["error"], "ATTACHMENT_REFUSED");
        assert_eq!(confined("link.png"), "PATH_OUTSIDE_ROOT");
        // A link further up is refused as well, with and without a root.
        fs::create_dir(dir.join("root/sub")).unwrap();
        fs::write(dir.join("root/sub/in.png"), &png).unwrap();
        symlink("root", dir.join("linked")).unwrap();
        symlink("sub", dir.join("root/linked")).unwrap();
        for path in ["linked/in.png", "linked/sub/in.png", "root/linked/in.png"] {
            let refused = send(id, &[&format!("file={path}")], 1);
            assert_eq!(refused["error"], "ATTACHMENT_REFUSED", "{path}");
        }
        assert_eq!(confined("linked/in.png"), "PATH_OUTSIDE_ROOT");
    }

    let requests = worker.join().unwrap();
    let input = |i: usize| {
        let body: Value = serde_json::from_slice(&requests[i].1).unwrap();
        body["params"]["arguments"]["input"].clone()
    };
    let file = |name: &str, mime: &str, bytes: &[u8]| {
        json!({"fileName":name,"mimeType":mime,"byteSize":bytes.len(),
            "sha256":digest(bytes),"contentBase64":STANDARD.encode(bytes)})
    };
    let photo = file("plan=1.png", "image/png", &png);
    let memo = file("memo.txt", "text/plain", "메모".as_bytes());
    assert_eq!(
        input(1),
        json!({"note":"n","data":{"a":1,"photo":photo},"files":[memo]})
    );
    // This action's schema knows no size and digest, so the gateway would refuse them.
    assert_eq!(
        input(2)["file"],
        json!({"fileName":"plan=1.png","mimeType":"image/png","contentBase64":L_SHAPE})
    );
    assert_eq!(input(3)["file"]["byteSize"], LIMIT);
    // The other limit of the gateway. The file that is one byte larger never got there.
    let base64 = input(3)["file"]["contentBase64"].as_str().unwrap().len();
    assert!(base64 <= 7_000_000, "{base64}");
    assert_eq!(requests.len(), 4);
}

/// Stands in for the browser launcher, so no real browser opens.
#[cfg(unix)]
#[test]
fn an_editor_page_opens_only_on_the_same_origin() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let mut open = action("demand.editor.freecut.open", "low");
    open["editorKind"] = json!("freecut");
    open["interactiveOp"] = json!("open");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let good = format!("{origin}/mcp/demand?editor=a.b&delegatedWorkspaceId=w%3A1");
    let refused = [
        (
            format!("http://localhost:{port}/e"),
            "EDITOR_ORIGIN_MISMATCH",
        ),
        (
            format!("https://127.0.0.1:{port}/e"),
            "EDITOR_ORIGIN_MISMATCH",
        ),
        ("http://127.0.0.1:1/e".to_owned(), "EDITOR_ORIGIN_MISMATCH"),
        ("https://gearup.kr/e".to_owned(), "EDITOR_ORIGIN_MISMATCH"),
        ("http://gearup.kr/e".to_owned(), "UNSAFE_URL"),
        (format!("http://user:pw@127.0.0.1:{port}/e"), "UNSAFE_URL"),
        ("file:///etc/passwd".to_owned(), "INVALID_URL"),
        ("javascript:alert(1)".to_owned(), "INVALID_URL"),
    ];
    let session = |url: &str| rpc(json!({"sessionUrl":url}));
    let mut answers = vec![session(&good), session(&good), session(&good)];
    answers.extend(refused.iter().map(|(url, _)| session(url)));
    let (server, worker) = mock_on(listener, answers, |_| "200 OK");
    assert_eq!(server, origin);
    fs::write(dir.join("m.json"), manifest(vec![open]).to_string()).unwrap();
    let sync = ["sync", "--server", &server, "--manifest-file", "m.json"];
    run(dir, &sync, 0);

    let (bin, log) = (dir.join("bin"), dir.join("opened"));
    fs::create_dir(&bin).unwrap();
    for name in ["open", "xdg-open"] {
        fs::write(
            bin.join(name),
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OPENED\"\n",
        )
        .unwrap();
        chmod(&bin.join(name), 0o755);
    }
    let edit = |open: &[&str], code: i32| {
        let output = gearup(dir)
            .env("PATH", &bin)
            .env("OPENED", &log)
            .args([
                "editor",
                "open",
                "--kind",
                "freecut",
                "--resource-id",
                "42",
                "--json",
            ])
            .args(open)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert!(edit(&[], 0)["opened"].is_null());
    // The same tool over MCP has no such switch.
    let arguments = json!({"editorKind":"freecut","resourceId":"42"});
    let mut command = gearup(dir);
    command.env("PATH", &bin).env("OPENED", &log);
    let call = json!({"name":"editor.open","arguments":arguments});
    let reply = stdio_calls(&mut command, vec![call]);
    assert_eq!(reply[0]["structuredContent"]["sessionUrl"], good);
    assert!(!log.exists());

    assert_eq!(edit(&["--open"], 0)["opened"], true);
    assert_eq!(fs::read_to_string(&log).unwrap(), format!("{good}\n"));
    fs::remove_file(&log).unwrap();
    for (url, expected) in &refused {
        assert_eq!(edit(&["--open"], 1)["error"], *expected, "{url}");
    }
    assert!(!log.exists());
    worker.join().unwrap();
}

/// The whole answers to these requests from a stdio MCP server.
fn stdio_requests(command: &mut Command, requests: Vec<(&str, Value)>) -> Vec<Value> {
    stdio_requests_as(command, &[], requests)
}

fn stdio_requests_as(
    command: &mut Command,
    options: &[&str],
    requests: Vec<(&str, Value)>,
) -> Vec<Value> {
    let mut child = command
        .arg("mcp")
        .args(options)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut tx = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut answer = || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap();
    writeln!(tx, "{}", initialize()).unwrap();
    let mut answers = vec![answer()];
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    writeln!(tx, "{ready}").unwrap();
    for (method, params) in requests {
        let request = json!({"jsonrpc":"2.0","id":2,"method":method,"params":params});
        writeln!(tx, "{request}").unwrap();
        answers.push(answer());
    }
    drop(tx);
    assert!(child.wait().unwrap().success());
    answers
}

#[test]
fn resources_and_prompts_come_from_the_gateway() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let uri = "gearup://manuals/demand";
    let exchanges = [
        (
            "resources/list",
            json!({"cursor":"p2"}),
            json!({"resources":[{"uri":uri,"name":"manual"}],"nextCursor":"p3"}),
        ),
        (
            "resources/templates/list",
            json!({}),
            json!({"resourceTemplates":[{"uriTemplate":"gearup://manuals/{role}","name":"manuals"}]}),
        ),
        (
            "resources/read",
            json!({"uri":uri}),
            json!({"contents":[{"uri":uri,"mimeType":"text/markdown","text":"# 안내"}]}),
        ),
        (
            "prompts/list",
            json!({}),
            json!({"prompts":[{"name":"apply","arguments":[{"name":"id","required":true}]}]}),
        ),
        (
            "prompts/get",
            json!({"name":"apply","arguments":{"id":"7"}}),
            json!({"messages":[{"role":"user","content":{"type":"text","text":"신청"}}]}),
        ),
    ];
    let error = |code: i64, message: &str| {
        let error = json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":message}});
        ("application/json", error.to_string())
    };
    let mut answers = vec![signed(manifest(vec![]))];
    for (_, _, result) in &exchanges {
        let answer = json!({"jsonrpc":"2.0","id":1,"result":result});
        answers.push(("application/json", answer.to_string()));
    }
    answers.extend([
        error(-32002, "RESOURCE_NOT_FOUND"),
        error(-32601, "METHOD_NOT_FOUND"),
        error(-32601, "METHOD_NOT_FOUND"),
        (
            "application/json",
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_owned(),
        ),
    ]);
    let (server, worker) = mock(answers);
    let with_token = || {
        let mut cmd = gearup(dir);
        cmd.env("GEARUP_TOKEN", "fixture-secret")
            .env("GEARUP_TOKEN_ORIGIN", &server);
        cmd
    };
    let synced = with_token()
        .args(["sync", "--server", &server, "--role", "demand"])
        .args(["--company", "7", "--json"])
        .output()
        .unwrap();
    assert!(synced.status.success(), "{synced:?}");

    let mut requests: Vec<_> = exchanges
        .iter()
        .map(|(method, params, _)| (*method, params.clone()))
        .collect();
    requests.extend([
        ("resources/read", json!({"uri":"gearup://none"})),
        ("prompts/list", json!({})),
        ("prompts/get", json!({"name":"none"})),
        ("resources/read", json!({"uri":uri})),
    ]);
    let replies = stdio_requests(&mut with_token(), requests);
    for kind in ["tools", "resources", "prompts"] {
        assert!(replies[0]["result"]["capabilities"][kind].is_object());
    }
    for ((method, _, result), reply) in exchanges.iter().zip(&replies[1..]) {
        assert_eq!(reply["result"], *result, "{method}");
    }
    assert_eq!(replies[6]["error"]["code"], -32002);
    assert_eq!(replies[6]["error"]["message"], "RESOURCE_NOT_FOUND");
    // A gateway that does not know the method has nothing to list, but still cannot get a prompt.
    assert_eq!(replies[7]["result"], json!({"prompts":[]}));
    assert_eq!(replies[8]["error"]["code"], -32601);
    assert_eq!(replies[9]["error"]["message"], "INVALID_RPC");

    let sent = worker.join().unwrap();
    for ((method, params, _), (head, body)) in exchanges.iter().zip(&sent[1..]) {
        let head = head.to_lowercase();
        assert!(head.starts_with("post /mcp/demand "), "{head}");
        assert!(head.contains("authorization: bearer fixture-secret"));
        assert!(head.contains("x-gearup-active-tenant: 7"));
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body["method"], *method);
        assert_eq!(body["params"], *params);
    }
}

/// Only an accepted request can tell that the method does not exist. A refused one with the same
/// code is not an empty list.
#[test]
fn a_refused_list_is_not_an_empty_list() {
    let lists = ["resources/list", "resources/templates/list", "prompts/list"];
    for (status, fails) in [
        ("200 OK", false),
        ("401 Unauthorized", true),
        ("403 Forbidden", true),
        ("404 Not Found", true),
        ("500 Internal Server Error", true),
    ] {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let error = json!({"jsonrpc":"2.0","id":1,
            "error":{"code":-32601,"message":"GATEWAY_WORDS"}});
        let answers = vec![("application/json", error.to_string()); lists.len()];
        let (server, worker) = mock_with(answers, move |_| status);
        fs::write(dir.join("m.json"), manifest(vec![]).to_string()).unwrap();
        let sync = ["sync", "--server", &server, "--manifest-file", "m.json"];
        run(dir, &sync, 0);
        let mut command = gearup(dir);
        command
            .env("GEARUP_TOKEN", "fixture-secret")
            .env("GEARUP_TOKEN_ORIGIN", &server);
        let requests = lists.iter().map(|method| (*method, json!({}))).collect();
        let replies = stdio_requests(&mut command, requests);
        for (method, reply) in lists.iter().zip(&replies[1..]) {
            if fails {
                assert!(reply["result"].is_null(), "{status} {method} {reply}");
                assert_eq!(reply["error"]["message"], "GATEWAY_WORDS");
                // Not the code that clients take for a method that is not there.
                assert_eq!(reply["error"]["code"], -32603, "{status} {method}");
            } else {
                let list = reply["result"].as_object().unwrap();
                assert!(list.values().any(|v| *v == json!([])), "{method} {reply}");
            }
        }
        assert_eq!(worker.join().unwrap().len(), lists.len());
    }
}

/// Guard of R1-C4. An accepted answer has either a result or an error. One with both is broken, and
/// its code for a missing method must not turn it into an empty list.
#[test]
fn a_list_with_a_result_and_an_error_is_refused() {
    let lists = [
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
        ("prompts/list", "prompts"),
    ];
    let missing = json!({"code":-32601,"message":"GATEWAY_WORDS"});
    for (result, error) in [
        (Some(json!({})), Some(missing.clone())),
        (Some(Value::Null), Some(missing)),
        (Some(json!({})), Some(Value::Null)),
        (None, Some(Value::Null)),
        (None, None),
    ] {
        for stream in [false, true] {
            let tmp = tempdir().unwrap();
            let dir = tmp.path();
            let answer = |(_, key): &(&str, &str)| {
                let mut answer = json!({"jsonrpc":"2.0","id":1});
                if let Some(result) = &result {
                    answer["result"] = result.clone();
                    if result.is_object() {
                        answer["result"][key] = json!([]);
                    }
                }
                if let Some(error) = &error {
                    answer["error"] = error.clone();
                }
                if stream {
                    ("text/event-stream", format!("data: {answer}\n\n"))
                } else {
                    ("application/json", answer.to_string())
                }
            };
            let (server, worker) = mock(lists.iter().map(answer).collect());
            fs::write(dir.join("m.json"), manifest(vec![]).to_string()).unwrap();
            let sync = ["sync", "--server", &server, "--manifest-file", "m.json"];
            run(dir, &sync, 0);
            let requests = lists.iter().map(|(method, _)| (*method, json!({})));
            let replies = stdio_requests(&mut gearup(dir), requests.collect());
            for reply in &replies[1..] {
                assert!(reply["result"].is_null(), "{result:?} {error:?} {reply}");
                assert_eq!(reply["error"]["code"], -32603, "{reply}");
                assert_eq!(reply["error"]["message"], "INVALID_RPC");
            }
            assert_eq!(worker.join().unwrap().len(), lists.len());
        }
    }
}

#[test]
fn resources_and_prompts_need_a_session_of_the_same_role() {
    let all = || {
        vec![
            ("resources/list", json!({})),
            ("resources/templates/list", json!({})),
            ("resources/read", json!({"uri":"gearup://me/context"})),
            ("prompts/list", json!({})),
            ("prompts/get", json!({"name":"apply"})),
        ]
    };
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    for reply in &stdio_requests(gearup(dir).env_remove("GEARUP_SERVER"), all())[1..] {
        assert_eq!(reply["error"]["code"], -32600, "{reply}");
        assert_eq!(reply["error"]["message"], "SYNC_REQUIRED");
        assert_eq!(reply["error"]["data"]["error"], "SYNC_REQUIRED");
        assert!(reply["error"]["data"]["detail"].is_string());
    }
    sync(dir, manifest(vec![]), 0);
    // The token belongs to another origin, so nothing is sent.
    let mut moved = gearup(dir);
    moved
        .env("GEARUP_TOKEN", "fixture-secret")
        .env("GEARUP_TOKEN_ORIGIN", "https://gearup.kr");
    for reply in &stdio_requests(&mut moved, all())[1..] {
        assert_eq!(reply["error"]["message"], "TOKEN_ORIGIN_MISMATCH");
        assert!(!reply.to_string().contains("fixture-secret"));
    }
    let path = dir.join("session.json");
    let mut session: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    session["role"] = json!("admin");
    session["manifest"]["document"]["role"] = json!("admin");
    session["manifest"]["sha256"] = json!(digest(
        session["manifest"]["document"].to_string().as_bytes()
    ));
    fs::write(&path, session.to_string()).unwrap();
    let mut pinned = gearup(dir);
    let replies = stdio_requests_as(&mut pinned, &["--role", "demand"], all());
    for reply in &replies[1..] {
        assert_eq!(reply["error"]["message"], "CROSS_ROLE_FORBIDDEN", "{reply}");
    }
}

#[test]
fn listed_tools_carry_hints_and_exact_schemas() {
    let tmp = tempdir().unwrap();
    let sized = |mut arguments: Value| {
        arguments["bytes_base64"] = json!(L_SHAPE);
        json!({"name":"floorplan.vectorize","arguments":arguments})
    };
    let replies = stdio_requests(
        &mut gearup(tmp.path()),
        vec![
            ("tools/list", json!({})),
            (
                "tools/call",
                json!({"name":"floorplan.vectorize","arguments":{"bytes_base64":L_SHAPE}}),
            ),
            (
                "tools/call",
                json!({"name":"floorplan.vectorize",
                    "arguments":{"bytes_base64":L_SHAPE,"widthMm":8000,"depthMm":6000}}),
            ),
            (
                "tools/call",
                json!({"name":"floorplan.vectorize",
                    "arguments":{"bytes_base64":L_SHAPE,"widthMm":8000}}),
            ),
            ("tools/call", sized(json!({"widthMm":null}))),
            ("tools/call", sized(json!({"depthMm":null}))),
            ("tools/call", sized(json!({"widthMm":null,"depthMm":null}))),
            ("tools/call", sized(json!({"widthMm":null,"depthMm":6000}))),
        ],
    );
    let tools = replies[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 29);
    for tool in tools {
        let hints = tool["annotations"].as_object().unwrap();
        assert_eq!(hints.len(), 5, "{tool}");
        assert!(tool["description"].as_str().unwrap().ends_with('.'));
    }
    let find = |name: &str| tools.iter().find(|tool| tool["name"] == name).unwrap();
    assert_eq!(
        find("gearup.run_action")["annotations"]["destructiveHint"],
        true
    );
    // Without a role, the first use of these signs in at the gateway and saves the session.
    for name in ["gearup.status", "gearup.discover_actions"] {
        let hints = &find(name)["annotations"];
        assert_eq!(hints["readOnlyHint"], false, "{name}");
        assert_eq!(hints["openWorldHint"], true, "{name}");
        assert_eq!(hints["destructiveHint"], false, "{name}");
    }
    assert_eq!(find("gearup.whoami")["annotations"]["readOnlyHint"], true);
    let list = vec![("tools/list", json!({}))];
    let pinned = stdio_requests_as(&mut gearup(tmp.path()), &["--role", "demand"], list);
    let pinned = pinned[1]["result"]["tools"].as_array().unwrap();
    for name in ["gearup.status", "gearup.discover_actions"] {
        let tool = pinned.iter().find(|tool| tool["name"] == name).unwrap();
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(tool["annotations"]["openWorldHint"], false, "{name}");
    }
    for name in ["ooxml.pptx_patch", "ooxml.hwpx_patch"] {
        let request = &find(name)["inputSchema"]["properties"]["request"];
        let kinds = &request["properties"]["patches"]["items"]["oneOf"];
        assert_eq!(kinds[0]["properties"]["kind"]["const"], "text");
        assert_eq!(kinds[1]["properties"]["kind"]["const"], "media");
        assert!(request["properties"]["expected_revision_sha256"].is_object());
    }
    for (reply, unit) in [(&replies[2], "px"), (&replies[3], "mm")] {
        assert_eq!(reply["result"]["structuredContent"]["result"]["unit"], unit);
    }
    assert_eq!(replies[4]["result"]["isError"], true);
    let error = &replies[4]["result"]["structuredContent"]["error"];
    assert!(error.as_str().unwrap().contains("must be given together"));
    // A size of null is not a size that was left out.
    for reply in &replies[5..] {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        let error = &reply["result"]["structuredContent"]["error"];
        assert!(error.as_str().unwrap().contains("null"), "{reply}");
    }
}
