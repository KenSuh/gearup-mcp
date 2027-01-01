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
