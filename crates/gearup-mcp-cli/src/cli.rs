use crate::{
    Result, action_files, doctor, failure,
    local_engines::TOOLS,
    mcp_server,
    oauth::{self, LoginOptions},
    registry_sync::{Caller, execute, execute_with, switch_context, sync, whoami},
    remote_app, remote_bridge,
    session::{Role, Scope, Snapshot, SwitchTarget},
};
use clap::{Arg, ArgAction, ArgMatches, Args, Command, FromArgMatches, value_parser};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

fn option(key: &'static str) -> Arg {
    Arg::new(key).long(key)
}
fn role(help: &'static str) -> Arg {
    option("role").value_parser(value_parser!(Role)).help(help)
}
fn input() -> Arg {
    option("input-json").help("JSON object of parameters for this operation")
}
fn group(name: &'static str) -> Command {
    Command::new(name).subcommand_required(true)
}

fn command() -> Command {
    let mut root = group("gearup")
        .about("Run local GearUp engines and role-scoped gateway actions")
        .after_help("Sign in with 'gearup login', which keeps the tokens in GEARUP_CREDENTIALS_FILE or credentials.json beside the session file, or set GEARUP_TOKEN, which takes precedence. Set GEARUP_TOKEN and GEARUP_TOKEN_ORIGIN (scheme, host and port) for initial gateway authentication or a change of origin. An MCP server without --role signs in on first use when GEARUP_SERVER is also set. GEARUP_SESSION_FILE overrides ~/.gearup/session.json. MCP file inputs require GEARUP_FILE_ROOT. HTTP MCP uses GEARUP_MCP_HTTP_SECRET or a generated Bearer secret printed to stderr. Use --input-json for operation parameters.")
        .version(env!("CARGO_PKG_VERSION"))
        .arg(
            option("json")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Compact JSON on stdout"),
        )
        .subcommand(Command::new("status").about("Show active scope, manifest digest and local engines"))
        .subcommand(
            Command::new("doctor")
                .about("Check the login, environment, session, server and local engines. Changes nothing")
                .arg(option("server").help("Uses the synced server if omitted"))
                .arg(
                    option("offline")
                        .action(ArgAction::SetTrue)
                        .help("Skip the check that connects to the server"),
                ),
        )
        .subcommand(
            Command::new("login")
                .about("Sign in with the browser, store the tokens and sync the account")
                .arg(option("server").required(true))
                .arg(role("Detected from the account if omitted"))
                .arg(
                    option("no-open")
                        .action(ArgAction::SetTrue)
                        .help("Only print the sign-in address on stderr"),
                )
                .arg(
                    option("timeout-secs")
                        .default_value("300")
                        .value_parser(value_parser!(u64).range(1..=3600))
                        .help("How long to wait for the sign-in"),
                ),
        )
        .subcommand(
            Command::new("logout").about("Delete the stored login and session from this computer"),
        )
        .subcommand(Scope::augment_args(
            Command::new("sync")
                .about("Cache a role manifest from the gateway or an exported file")
                .arg(role("Detected from the account or the manifest file if omitted"))
                .arg(option("server").help(
                    "Uses the synced server, GEARUP_SERVER or the server of the login if omitted",
                ))
                .arg(option("manifest-file").value_parser(value_parser!(PathBuf))),
        ))
        .subcommand(
            Command::new("whoami")
                .about("List the account's roles, companies, access, lanes and workspaces")
                .arg(option("server").help("Uses the synced server if omitted")),
        )
        .subcommand(SwitchTarget::augment_args(
            Command::new("switch")
                .about("Switch role, company, supplier, lane or workspace and sync its manifest"),
        ))
        .subcommand(
            group("actions")
                .about("Discover or run an action from the verified cache")
                .subcommand(Command::new("discover").args([
                    option("domain"),
                    option("editor"),
                    option("query"),
                ]))
                .subcommand(
                    Command::new("run")
                        .arg(Arg::new("action-id").required(true))
                        .arg(input().required(true))
                        .arg(
                            option("confirm-token")
                                .help("Explicit approval for an irreversible action"),
                        )
                        .arg(option("attach").action(ArgAction::Append).value_name("DOT.PATH=FILE").help(
                            "Put a local file of up to 5 MiB into the input. Can be repeated. No link may be in its path. Relative to GEARUP_FILE_ROOT if that is set",
                        ))
                        .arg(option("out").value_name("FILE").help(
                            "Verify the file in the answer and save it here. No link may be in its path. Relative to GEARUP_FILE_ROOT if that is set",
                        )),
                ),
        )
        .subcommand(
            group("taxonomy").about("Query the gateway for current taxonomy codes").subcommand(Command::new("list").arg(Arg::new("kind").required(true))),
        )
        .subcommand(
            Command::new("mcp")
                .about("Serve MCP over stdio or loopback HTTP at /mcp")
                .arg(role("Pin the server to one role. Follows the synced role if omitted"))
                .arg(
                    option("transport")
                        .default_value("stdio")
                        .value_parser(["stdio", "http"]),
                )
                .arg(
                    option("bind")
                        .default_value("127.0.0.1:0")
                        .value_parser(value_parser!(SocketAddr)),
                ),
        )
        .subcommand(
            group("remote")
                .about("Get the GearUp Remote installer and launch page for the current role")
                .subcommand(
                    Command::new("info").about("Show the role's installer, version and SHA-256"),
                )
                .subcommand(
                    Command::new("download")
                        .about("Download the installer and verify its SHA-256. Never starts it")
                        .arg(option("out-dir").default_value("."))
                        .arg(
                            option("force")
                                .action(ArgAction::SetTrue)
                                .help("Download again even if the verified file is present"),
                        ),
                )
                .subcommand(
                    Command::new("launch")
                        .about("Show the launch page, the local installer and the next step")
                        .arg(
                            option("out-dir")
                                .default_value(".")
                                .help("Folder to look for the installer in"),
                        )
                        .arg(
                            option("open")
                                .action(ArgAction::SetTrue)
                                .help("Open the launch page in the default browser"),
                        ),
                ),
        )
        .subcommand(Command::new("repl").about("Run commands interactively until quit or EOF"))
        .subcommand(
            Command::new("watch").about("Stream authenticated live reload events as JSON lines")
                .arg(option("max-reconnects").default_value("0").value_parser(value_parser!(u8))
                    .help("Reconnect after stream closure with bounded backoff")),
        );
    let mut editors = group("editor").about("Open, inspect or patch a role-visible editor");
    for op in ["open", "inspect", "patch"] {
        let mut cmd = Command::new(op)
            .arg(option("kind").required(true))
            .arg(option("resource-id"))
            .arg(input());
        if op != "inspect" {
            cmd = cmd.arg(option("base-revision").help("Revision that this starts from"));
        }
        if op == "open" {
            cmd = cmd.arg(
                option("open")
                    .action(ArgAction::SetTrue)
                    .help("Open the editor in the default browser"),
            );
        }
        if op == "patch" {
            cmd = cmd.args([
                option("etag").conflicts_with("base-revision"),
                option("changes"),
            ]);
        }
        editors = editors.subcommand(cmd);
    }
    root = root.subcommand(editors);
    for group_name in ["media", "ooxml", "floorplan", "landing"] {
        let mut section =
            group(group_name).about("Run in-process with --input and/or --input-json");
        for tool in TOOLS.iter().filter(|t| t.group() == group_name) {
            let mut cmd = Command::new(tool.command())
                .about(format!("Parameters: {}", tool.fields))
                .arg(input());
            if group_name == "landing" {
                cmd = cmd.arg(option("kind").required(true).value_parser(["zip", "html"]));
            }
            if tool.name == "media.split_plan" {
                cmd = cmd.args([
                    option("width"),
                    option("height"),
                    option("cut-ratios").help("JSON array of fractions"),
                ]);
            } else {
                cmd = cmd.arg(option("input").help("Binary input or floor plan JSON file"));
            }
            section = section.subcommand(cmd);
        }
        root = root.subcommand(section);
    }
    root
}

fn arg<'a>(m: &'a ArgMatches, key: &str) -> Option<&'a str> {
    m.try_get_one::<String>(key)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn object(m: &ArgMatches) -> Result<Value> {
    let v: Value =
        serde_json::from_str(arg(m, "input-json").unwrap_or("{}")).map_err(|_| "INVALID_JSON")?;
    if !v.is_object() {
        return Err("OBJECT_REQUIRED".into());
    }
    Ok(v)
}

async fn one(name: &str, m: &ArgMatches) -> Result<Value> {
    if name == "status" {
        return execute("gearup.status", json!({}), Caller::Cli).await;
    }
    if name == "doctor" {
        return doctor::run(arg(m, "server"), m.get_flag("offline")).await;
    }
    if name == "login" {
        let options = LoginOptions {
            role: m.get_one::<Role>("role").copied(),
            open_browser: !m.get_flag("no-open"),
            wait: Duration::from_secs(*m.get_one::<u64>("timeout-secs").unwrap()),
        };
        return oauth::login(arg(m, "server").unwrap(), options).await;
    }
    if name == "logout" {
        return oauth::logout().await;
    }
    if name == "sync" {
        return sync(
            arg(m, "server"),
            m.get_one::<Role>("role").copied(),
            Scope::from_arg_matches(m).map_err(|_| "INVALID_SCOPE")?,
            m.get_one::<PathBuf>("manifest-file").map(|p| p.as_path()),
        )
        .await;
    }
    if name == "whoami" {
        return whoami(arg(m, "server")).await;
    }
    if name == "switch" {
        let target = SwitchTarget::from_arg_matches(m).map_err(|_| "INVALID_SCOPE")?;
        return switch_context(target).await;
    }
    let (op, args) = m.subcommand().ok_or("INVALID_COMMAND")?;
    if name == "remote" {
        return remote(op, args).await;
    }
    let mut data = object(args)?;
    let tool = match (name, op) {
        ("actions", "discover") => {
            data = json!({"domain":arg(args,"domain"),"editorKind":arg(args,"editor"),"query":arg(args,"query")});
            "gearup.discover_actions".to_owned()
        }
        ("actions", "run") => {
            let token = arg(args, "confirm-token");
            data = json!({"actionId":arg(args,"action-id"),"input":data,"confirmToken":token,"userApproved":token.is_some()});
            let attachments: Vec<String> = args
                .get_many("attach")
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            return action_files::run(data, &attachments, arg(args, "out")).await;
        }
        ("taxonomy", _) => {
            data = json!({"kind":arg(args,"kind")});
            "catalog.list_taxonomies".to_owned()
        }
        _ => {
            for (key, field) in [
                ("input", "input"),
                (
                    "kind",
                    if name == "editor" {
                        "editorKind"
                    } else {
                        "kind"
                    },
                ),
                ("resource-id", "resourceId"),
                ("etag", "etag"),
            ] {
                if let Some(value) = arg(args, key) {
                    data[field] = json!(value);
                }
            }
            for (key, field) in [
                ("changes", "changes"),
                ("width", "width"),
                ("height", "height"),
                ("cut-ratios", "cutRatios"),
            ] {
                if let Some(value) = arg(args, key) {
                    data[field] = serde_json::from_str(value).map_err(|_| "INVALID_JSON")?;
                }
            }
            if let Some(rev) = arg(args, "base-revision") {
                data["baseRevision"] = rev.parse::<u64>().map_or_else(|_| json!(rev), |n| json!(n));
            }
            format!("{name}.{}", op.replace('-', "_"))
        }
    };
    if tool == "editor.open" && args.get_flag("open") {
        // The answer has to fit the server that the request went to, so both use this snapshot.
        let snapshot = Snapshot::read()?;
        let session = snapshot.session(None)?.ok_or("SYNC_REQUIRED")?;
        let editor = execute_with(&tool, data, Caller::Cli, snapshot).await?;
        return remote_app::open_editor_page(&session.server, editor).await;
    }
    execute(&tool, data, Caller::Cli).await
}

async fn remote(op: &str, m: &ArgMatches) -> Result<Value> {
    match op {
        "info" => execute("gearup.remote_info", json!({}), Caller::Cli).await,
        "download" => {
            let args = json!({"outDir":arg(m, "out-dir"),"force":m.get_flag("force")});
            execute("gearup.remote_download", args, Caller::Cli).await
        }
        "launch" => {
            let args = json!({"outDir":arg(m, "out-dir")});
            let guide = execute("gearup.remote_launch_guide", args, Caller::Cli).await?;
            Ok(if m.get_flag("open") {
                remote_app::open_launch_page(guide).await
            } else {
                guide
            })
        }
        _ => Err("INVALID_COMMAND".into()),
    }
}

fn usage_error(err: clap::Error) -> Value {
    json!({"ok":false,"error":"INVALID_ARGUMENTS","detail":err.to_string()})
}

fn output(value: &Value, compact: bool) -> io::Result<()> {
    // A report is what the command was asked for, so it goes to stdout even if a check failed.
    if value["ok"] == false && value["error"] != "DOCTOR_CHECK_FAILED" {
        if !compact {
            return writeln!(io::stderr().lock(), "{value:#}");
        }
        let reason = value["error"].as_str().unwrap_or("OPERATION_FAILED");
        let detail = value["detail"].as_str().unwrap_or_default();
        eprintln!(
            "gearup: {} {}",
            reason.lines().next().unwrap_or_default(),
            detail.lines().next().unwrap_or_default()
        );
    }
    let mut out = io::stdout().lock();
    if compact {
        writeln!(out, "{value}")?;
    } else {
        writeln!(out, "{value:#}")?;
    }
    out.flush()
}

async fn repl(compact: bool) -> Result<()> {
    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        if stdin.is_terminal() {
            eprint!("gearup> ");
            let _ = io::stderr().flush();
        }
        let Some(line) = lines.next() else { break };
        let line = line.map_err(|_| "STDIN_ERROR")?;
        if matches!(line.trim(), "quit" | "exit") {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let words = shlex::split(&line);
        let result = match words
            .map(|v| command().try_get_matches_from(std::iter::once("gearup".to_string()).chain(v)))
        {
            Some(Ok(m)) => match m.subcommand() {
                Some(("repl" | "mcp" | "watch", _)) | None => failure("ONE_SHOT_REQUIRED"),
                Some((name, args)) => one(name, args).await.unwrap_or_else(failure),
            },
            Some(Err(err)) if !err.use_stderr() => {
                eprint!("{err}");
                continue;
            }
            Some(Err(err)) => usage_error(err),
            None => failure("INVALID_ARGUMENTS"),
        };
        output(&result, compact).map_err(|_| "STDOUT_ERROR")?;
    }
    Ok(())
}

async fn dispatch(matches: ArgMatches) -> Result<Option<Value>> {
    let (name, args) = matches.subcommand().ok_or("INVALID_COMMAND")?;
    match name {
        "mcp" => {
            mcp_server::serve(
                args.get_one::<Role>("role").copied(),
                arg(args, "transport") == Some("http"),
                *args.get_one::<SocketAddr>("bind").unwrap(),
            )
            .await?
        }
        "repl" => repl(matches.get_flag("json")).await?,
        "watch" => {
            let snapshot = Snapshot::read()?;
            let session = snapshot.session(None)?.ok_or("SYNC_REQUIRED")?;
            remote_bridge::live_reload(
                &mut snapshot.gateway(&session.server)?,
                &session,
                *args.get_one::<u8>("max-reconnects").unwrap(),
                |v| output(v, true).map_err(|_| "STDOUT_ERROR".into()),
            )
            .await?
        }
        _ => return one(name, args).await.map(Some),
    }
    Ok(None)
}

pub async fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let compact = args.iter().any(|a| a == "--json");
    let matches = match command().try_get_matches_from(args) {
        Ok(m) => m,
        Err(e) => {
            let code = ExitCode::from(e.exit_code() as u8);
            if compact && e.use_stderr() {
                let _ = output(&usage_error(e), true);
            } else {
                let _ = e.print();
            }
            return code;
        }
    };
    let value = match dispatch(matches).await {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(value)) => value,
        Err(error) => failure(error),
    };
    match output(&value, compact) {
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
        Ok(()) if value["ok"] == false => ExitCode::FAILURE,
        Ok(()) => ExitCode::SUCCESS,
    }
}

#[test]
fn clap_contract() {
    command().debug_assert();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::session::AFTER_READ;
    use sha2::{Digest, Sha256};
    use std::{
        env, fs,
        io::{BufReader, Read},
        net::TcpListener,
        path::Path,
        sync::mpsc::{Receiver, channel},
    };

    /// A gateway that answers every request and tells its head and body.
    fn gateway() -> (String, Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = channel();
        let page = format!("{origin}/editor");
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                let mut reader = BufReader::new(&socket);
                let mut text = String::new();
                while !text.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut text).unwrap(), 0);
                }
                text.make_ascii_lowercase();
                let length = text
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "));
                let mut body = vec![0; length.map_or(0, |n| n.parse().unwrap())];
                reader.read_exact(&mut body).unwrap();
                let answer = if text.starts_with("get /api/mcp/whoami ") {
                    json!({"sub":"s","kcpVerified":true,"defaultRole":null,
                        "roleSelectionRequired":false,
                        "roles":[{"role":"demand","companies":[]}]})
                } else {
                    json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"sessionUrl":page}}})
                }
                .to_string();
                text.push_str(std::str::from_utf8(&body).unwrap());
                tx.send(text).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
            }
        });
        (origin, rx)
    }

    /// Signs `account` in: its login, and a session whose action takes a file with or without a
    /// digest.
    fn sign_in(dir: &Path, account: &str, server: &str, digest: bool) {
        let action = |id: &str, editor: Value, op: Value| {
            json!({"role":"demand","id":id,"domain":"studio","title":"t","description":"d",
                "companySwitchRequired":false,"delegatedWorkspaceRequired":false,
                "mutationRisk":"low","byoAgentPhase":"deterministic_infra","editorKind":editor,
                "interactiveOp":op,"apiRoute":"POST /api/mcp/studio","binding":"gateway_contract",
                "localEngineCapability":null,"outputSchema":{},
                "inputSchema":{"properties":{"file":{
                    "properties":{"fileName":{},"mimeType":{},"contentBase64":{},"sha256":digest},
                    "additionalProperties":false}}}})
        };
        let document = json!({"role":"demand",
            "byoAgentPhases":["context_fetch","agent_local","validate_save"],
            "actions":[action("demand.studio.send", Value::Null, Value::Null),
                action("demand.editor.freecut.open", json!("freecut"), json!("open"))]});
        let sha256 = format!("{:x}", Sha256::digest(document.to_string()));
        let session = json!({"server":server,"loginId":account,"role":"demand","scope":{},
            "manifest":{"sha256":sha256,"document":document}});
        save(dir, "session.json", &session);
        store_login(dir, account, server);
    }

    fn store_login(dir: &Path, account: &str, server: &str) {
        let login = json!({"loginId":account,"server":server,"origin":server,
            "tokenEndpoint":format!("{server}/token"),"clientId":"c",
            "accessToken":format!("token-of-{account}"),"expiresAtEpochSecs":32_503_680_000_u64});
        save(dir, "credentials.json", &login);
    }

    fn save(dir: &Path, name: &str, content: &Value) {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, content.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The variables are those of the process, so a test that needs its own runs itself again. This
    /// does so and returns `None`, or returns the folder for the files if it is that second run.
    fn isolated(name: &str) -> Option<PathBuf> {
        if let Some(dir) = env::var_os("GEARUP_TEST_SNAPSHOT") {
            return Some(dir.into());
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let output = std::process::Command::new(env::current_exe().unwrap())
            .args(["--exact", name])
            .env("GEARUP_TEST_SNAPSHOT", &dir)
            .env("GEARUP_SESSION_FILE", dir.join("session.json"))
            // No browser is found here, so opening one fails after the address was accepted.
            .env("PATH", &dir)
            .env_remove("GEARUP_CREDENTIALS_FILE")
            .env_remove("GEARUP_FILE_ROOT")
            .env_remove("GEARUP_SERVER")
            .env_remove("GEARUP_TOKEN")
            .env_remove("GEARUP_TOKEN_ORIGIN")
            .output()
            .unwrap();
        let told = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && told.contains("1 passed"),
            "{told}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        None
    }

    fn check(report: &Value, id: &str) -> Value {
        let checks = report["checks"].as_array().unwrap();
        checks.iter().find(|c| c["id"] == id).unwrap().clone()
    }

    /// Another account signs in at another server right after the command has read the files. What
    /// the command does then still has to belong to the first account as a whole.
    #[test]
    fn a_command_reads_the_sign_in_only_once() {
        let Some(dir) = isolated("cli::tests::a_command_reads_the_sign_in_only_once") else {
            return;
        };
        let (first, asked) = gateway();
        let (second, wrongly_asked) = gateway();
        fs::write(dir.join("memo.txt"), "memo").unwrap();
        let attachment = format!("file={}", dir.join("memo.txt").display());
        let out = dir.join("out").display().to_string();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let run = |args: &[&str]| {
            sign_in(&dir, "first", &first, false);
            let (reads, read) = channel();
            let (to, server) = (dir.clone(), second.clone());
            AFTER_READ.set(Some(Box::new(move || {
                sign_in(&to, "second", &server, true);
                reads.send(()).unwrap();
            })));
            let matches = command().try_get_matches_from([&["gearup"], args].concat());
            let matches = matches.unwrap();
            let (name, args) = matches.subcommand().unwrap();
            let result = runtime.block_on(one(name, args)).unwrap_or_else(failure);
            AFTER_READ.set(None);
            assert_eq!(read.iter().count(), 1, "{result}");
            let request = asked.try_recv().expect("the first server is asked");
            assert!(request.contains("authorization: bearer token-of-first"));
            assert!(asked.try_recv().is_err() && wrongly_asked.try_recv().is_err());
            (result, request)
        };

        let action = ["actions", "run", "demand.studio.send", "--input-json", "{}"];
        let (result, request) =
            run(&[&action[..], &["--attach", &attachment, "--out", &out]].concat());
        // The schema of the first account allows no digest.
        assert!(request.contains("memo.txt") && !request.contains("sha256"));
        assert_eq!(result["error"], "NO_FILE_IN_RESPONSE");

        let editor = [
            "editor",
            "open",
            "--kind",
            "freecut",
            "--resource-id",
            "4",
            "--open",
        ];
        assert_eq!(run(&editor).0["error"], "BROWSER_OPEN_FAILED");

        let (report, _) = run(&["doctor"]);
        let check = |id: &str| check(&report, id);
        for id in ["credentials", "token", "session", "remote"] {
            assert_eq!(check(id)["status"], "pass", "{report}");
        }
        assert_eq!(check("token")["details"]["origin"], first);
        assert_eq!(check("session")["details"]["server"], first);
        assert_eq!(check("remote")["details"]["server"], first);
        assert_eq!(check("remote")["details"]["activeRole"], "demand");
    }

    /// The session file cannot be read, and another account signs in right after that was found.
    /// The report is still about the login that was read before, and no other one is read.
    #[test]
    fn doctor_keeps_the_login_when_the_session_cannot_be_read() {
        const NAME: &str = "cli::tests::doctor_keeps_the_login_when_the_session_cannot_be_read";
        let Some(dir) = isolated(NAME) else {
            return;
        };
        let (first, asked) = gateway();
        let (second, wrongly_asked) = gateway();
        store_login(&dir, "first", &first);
        fs::create_dir(dir.join("session.json")).unwrap();
        let (reads, read) = channel();
        let (to, server) = (dir.clone(), second);
        AFTER_READ.set(Some(Box::new(move || {
            store_login(&to, "second", &server);
            reads.send(()).unwrap();
        })));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = runtime.block_on(doctor::run(Some(&first), false)).unwrap();
        AFTER_READ.set(None);
        assert_eq!(read.iter().count(), 1, "{report}");
        for id in ["credentials", "token", "remote"] {
            assert_eq!(check(&report, id)["status"], "pass", "{report}");
        }
        assert_eq!(check(&report, "token")["details"]["origin"], first);
        assert_eq!(check(&report, "session")["status"], "fail");
        assert_eq!(check(&report, "session")["summary"], "SESSION_UNAVAILABLE");
        let request = asked.try_recv().expect("the first server is asked");
        assert!(request.contains("authorization: bearer token-of-first"));
        assert!(asked.try_recv().is_err() && wrongly_asked.try_recv().is_err());
    }
}
