//! 로그인·환경 변수·세션·서버 연결·로컬 엔진 상태를 읽기 전용으로 진단한다.
use crate::{
    Error, Result,
    credentials::{self, Stored},
    failure, local_engines,
    registry_sync::default_server,
    remote_bridge::{self, Gateway},
    session::{self, Session, Snapshot, Unread},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{env, path::Path};

/// Ordered from best to worst, so the worst check decides on the whole report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Skipped,
    Pass,
    Warn,
    Fail,
}

#[derive(Serialize)]
struct Check {
    id: &'static str,
    status: Status,
    summary: String,
    remediation: Option<String>,
    details: Value,
}

impl Check {
    fn new(id: &'static str, status: Status, summary: impl Into<String>) -> Self {
        Self {
            id,
            status,
            summary: summary.into(),
            remediation: None,
            details: json!({}),
        }
    }

    /// A check that ended with an error. Only its code is shown, or for an answer of the gateway its
    /// number, because the gateway's own words could repeat what was sent.
    fn failed(id: &'static str, error: impl Into<Error>, otherwise: &str) -> Self {
        let error = error.into();
        let summary = match &error {
            Error::Gateway(e) => format!("GATEWAY_ERROR ({})", e.code),
            error => error.to_string(),
        };
        let help = match error {
            Error::Gateway(_) => None,
            error => failure(error)["detail"].as_str().map(str::to_owned),
        };
        Self::new(id, Status::Fail, summary).fix(help.unwrap_or_else(|| otherwise.to_owned()))
    }

    fn fix(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}

const SIGN_IN: &str = "Run 'gearup login --server <url>'";
const SYNC: &str = "Run 'gearup sync --server <url>'";

/// Runs every check. Nothing is written, and a stored login is not renewed.
pub(crate) async fn run(server: Option<&str>, offline: bool) -> Result<Value> {
    // Every check is about the one sign-in that was read here, also if the session file failed.
    let (snapshot, login) = match Snapshot::read_or_login() {
        Ok(snapshot) => {
            let login = snapshot.login().clone();
            (Ok(snapshot), login)
        }
        Err(unread) => {
            let Unread { error, login } = *unread;
            (Err(error), login)
        }
    };
    let token = env::var_os("GEARUP_TOKEN").is_some();
    let session = snapshot.as_ref().ok().and_then(|s| s.session(None).ok()?);
    let pin = snapshot.as_ref().ok().and_then(Snapshot::saved_origin);
    let known = match (server, &snapshot) {
        (Some(server), _) => Some(server.to_owned()),
        (None, Ok(snapshot)) => default_server(session.as_ref(), snapshot).ok().flatten(),
        (None, Err(_)) => env::var("GEARUP_SERVER").ok(),
    };
    let known = known.as_deref();
    let checks = [
        credentials_check(&login, token),
        token_check(&login, token, known, pin.as_deref()),
        file_root_check(),
        session_check(&snapshot),
        remote_check(known, pin.as_deref(), &login, session.as_ref(), offline).await,
        engines_check(),
    ];
    let worst = checks.iter().map(|check| check.status).max();
    let worst = worst.unwrap_or(Status::Pass);
    let mut report = json!({
        "ok":worst != Status::Fail,
        "status":worst,
        "version":env!("CARGO_PKG_VERSION"),
        "offline":offline,
        "checks":checks,
    });
    if worst == Status::Fail {
        report["error"] = json!("DOCTOR_CHECK_FAILED");
    }
    Ok(report)
}

/// The permission bits of a file, where the system has them.
#[cfg(unix)]
fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(std::fs::metadata(path).ok()?.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_: &Path) -> Option<u32> {
    None
}

fn credentials_check(login: &Stored, token: bool) -> Check {
    const ID: &str = "credentials";
    let path = match credentials::path() {
        Ok(path) => path,
        Err(reason) => {
            return Check::failed(ID, reason, "Set HOME or GEARUP_CREDENTIALS_FILE");
        }
    };
    // As it was when the login was read, which may be gone by now.
    let exists = match login {
        Ok(login) => login.is_some(),
        Err(_) => path.exists(),
    };
    let mode = mode(&path);
    let check = if mode.is_some_and(|mode| mode & 0o077 != 0) {
        Check::new(ID, Status::Fail, "Other users can open the stored login")
            .fix("Run 'chmod 600' on the file in details.path")
    } else {
        match login {
            Err(reason) => Check::failed(ID, *reason, SIGN_IN),
            Ok(Some(_)) => Check::new(ID, Status::Pass, "The stored login is readable and private"),
            Ok(None) if token => {
                Check::new(ID, Status::Pass, "No stored login. GEARUP_TOKEN is used")
            }
            Ok(None) => Check::new(ID, Status::Warn, "No stored login").fix(SIGN_IN),
        }
    };
    check.details(json!({
        "path":path.display().to_string(),
        "exists":exists,
        "mode":mode.map(|mode| format!("{mode:04o}")),
    }))
}

fn token_check(login: &Stored, token: bool, server: Option<&str>, pin: Option<&str>) -> Check {
    const ID: &str = "token";
    if token {
        return environment_token(login, server, pin).unwrap_or_else(|error| {
            Check::failed(
                ID,
                error,
                "Set GEARUP_TOKEN and GEARUP_TOKEN_ORIGIN (scheme, host and port), or unset both",
            )
            .details(json!({"source":"environment"}))
        });
    }
    let login = match login {
        Ok(Some(login)) => login,
        Ok(None) => return Check::new(ID, Status::Warn, "Not signed in").fix(SIGN_IN),
        Err(_) => {
            return Check::new(ID, Status::Skipped, "The stored login cannot be used")
                .fix("See the credentials check");
        }
    };
    let renewable = login.refresh_token.is_some();
    let other_server = server
        .and_then(|server| remote_bridge::origin_of(server).ok())
        .is_some_and(|origin| origin != login.origin);
    let check = if login.expires_soon() && !renewable {
        Check::new(ID, Status::Fail, "The stored login has ended").fix(SIGN_IN)
    } else if other_server {
        Check::new(ID, Status::Warn, "The stored login is for another server").fix(SIGN_IN)
    } else if env::var_os("GEARUP_TOKEN_ORIGIN").is_some() {
        Check::new(
            ID,
            Status::Warn,
            "GEARUP_TOKEN_ORIGIN has no effect without GEARUP_TOKEN",
        )
        .fix("Unset GEARUP_TOKEN_ORIGIN, or set GEARUP_TOKEN too")
    } else if login.expires_soon() {
        Check::new(
            ID,
            Status::Warn,
            "The access token has ended but can be renewed",
        )
        .fix("Nothing to do. The next command that connects renews it")
    } else {
        Check::new(ID, Status::Pass, "The stored login is valid")
    };
    check.details(json!({
        "source":"login",
        "origin":login.origin,
        "expiresAtEpochSecs":login.expires_at_epoch_secs,
        "renewable":renewable,
    }))
}

fn environment_token(login: &Stored, server: Option<&str>, pin: Option<&str>) -> Result<Check> {
    const ID: &str = "token";
    let configured = remote_bridge::configured_origin()?;
    let server = server.or(configured.as_deref()).or(pin);
    let (_, origin) = remote_bridge::pinned_token(server.ok_or("TOKEN_ORIGIN_REQUIRED")?, pin)?
        .ok_or("INVALID_TOKEN")?;
    let check = if matches!(login, Ok(None)) {
        Check::new(ID, Status::Pass, "GEARUP_TOKEN is set for this server")
    } else {
        Check::new(
            ID,
            Status::Warn,
            "GEARUP_TOKEN takes precedence over the stored login",
        )
        .fix("Unset GEARUP_TOKEN to use the stored login, or run 'gearup logout'")
    };
    Ok(check.details(json!({"source":"environment","origin":origin})))
}

fn file_root_check() -> Check {
    const ID: &str = "file_root";
    if env::var_os("GEARUP_FILE_ROOT").is_none() {
        return Check::new(ID, Status::Warn, "GEARUP_FILE_ROOT is not set")
            .fix("Set it to a folder if an MCP client has to read or save files");
    }
    match local_engines::file_root() {
        Ok(root) if root.is_dir() => Check::new(ID, Status::Pass, "The folder exists")
            .details(json!({"path":root.display().to_string()})),
        _ => Check::failed(
            ID,
            "INVALID_FILE_ROOT",
            "Set GEARUP_FILE_ROOT to a folder that exists",
        ),
    }
}

fn session_check(snapshot: &Result<Snapshot>) -> Check {
    const ID: &str = "session";
    let path = session::path().ok().map(|path| path.display().to_string());
    // Reading it compares the manifest with its SHA-256.
    let stored = match snapshot {
        Ok(snapshot) => snapshot.any_session(),
        Err(error) => Err(error.to_string().as_str().into()),
    };
    let session = match stored {
        Ok(Some(session)) => session,
        Ok(None) => {
            return Check::new(ID, Status::Warn, "Nothing is synced")
                .fix("Run 'gearup login --server <url>' or 'gearup sync --server <url>'")
                .details(json!({"path":path}));
        }
        Err(error) => return Check::failed(ID, error, SYNC).details(json!({"path":path})),
    };
    let usable = snapshot.as_ref().is_ok_and(|s| !s.is_empty());
    let check = if usable {
        Check::new(ID, Status::Pass, "The manifest matches its SHA-256")
    } else {
        Check::new(ID, Status::Warn, "The session belongs to another sign-in").fix(SYNC)
    };
    check.details(json!({
        "path":path,
        "server":session.server,
        "role":session.role,
        "manifestSha256":session.manifest.sha256,
    }))
}

async fn remote_check(
    server: Option<&str>,
    pin: Option<&str>,
    login: &Stored,
    session: Option<&Session>,
    offline: bool,
) -> Check {
    const ID: &str = "remote";
    if offline {
        return Check::new(ID, Status::Skipped, "Not checked with --offline");
    }
    let Some(server) = server else {
        return Check::new(ID, Status::Skipped, "No server is known")
            .fix("Name one with --server <url>");
    };
    let mut gateway = match Gateway::new(server, pin, login) {
        Ok(gateway) => gateway.without_renewal(),
        Err(error) => return Check::failed(ID, error, "Check the address in --server"),
    };
    let server = gateway.server().to_owned();
    let signed_in = gateway.is_authenticated();
    let who = match remote_bridge::whoami(&mut gateway).await {
        Ok(who) => who,
        Err(error) => {
            let details = json!({"server":server});
            let refused = matches!(&error, Error::Local(reason) if reason == "HTTP_401");
            let stale = matches!(login, Ok(Some(login))
                if login.expires_soon() && login.refresh_token.is_some());
            let check = if refused && !signed_in {
                Check::new(
                    ID,
                    Status::Warn,
                    "The server answers, but nobody is signed in",
                )
                .fix(SIGN_IN)
            } else if refused && stale && env::var_os("GEARUP_TOKEN").is_none() {
                Check::new(
                    ID,
                    Status::Warn,
                    "The server answers, but the access token has ended",
                )
                .fix("Nothing to do. The next command that connects renews it")
            } else if refused {
                Check::failed(ID, error, "Sign in again, or replace GEARUP_TOKEN")
            } else {
                Check::failed(
                    ID,
                    error,
                    "Check the address and the network, then try again",
                )
            };
            return check.details(details);
        }
    };
    let session = session.filter(|session| session.server == server);
    let lost = session.and_then(|s| who.resolve(s.role, &s.scope, None).err());
    let check = if who.roles().next().is_none() {
        Check::failed(ID, "NO_AUTHORIZED_ROLE", SIGN_IN)
    } else if let Some(error) = lost {
        Check::failed(ID, error, "Run 'gearup switch' or 'gearup sync'")
    } else if who.kcp_verified() == Some(false) {
        Check::new(
            ID,
            Status::Warn,
            "The account has not verified its identity (KCP)",
        )
        .fix("Verify it on the GearUp website. Some actions are refused until then")
    } else {
        Check::new(ID, Status::Pass, "The server accepts this account")
    };
    check.details(json!({
        "server":server,
        "roles":who.roles().collect::<Vec<_>>(),
        "kcpVerified":who.kcp_verified(),
        "activeRole":session.map(|s| s.role),
        "activeScope":session.map(|s| &s.scope),
    }))
}

/// Each local engine with a small request that it has to answer.
const PROBES: [(&str, &str, &str, &str); 4] = [
    (
        "rhwp_ooxml",
        "gearup-ooxml",
        "ooxml.hwpx_inspect",
        r#"{"bytes_base64":"UEsDBBQAAAAAAAAAIQCC8EFHEwAAABMAAAAIAAAAbWltZXR5cGVhcHBsaWNhdGlvbi9od3AremlwUEsDBBQAAAAAAAAAIQDKa3MeBAAAAAQAAAAVAAAAQ29udGVudHMvc2VjdGlvbjAueG1sPHMvPlBLAQIUAxQAAAAAAAAAIQCC8EFHEwAAABMAAAAIAAAAAAAAAAAAAACAAQAAAABtaW1ldHlwZVBLAQIUAxQAAAAAAAAAIQDKa3MeBAAAAAQAAAAVAAAAAAAAAAAAAACAATkAAABDb250ZW50cy9zZWN0aW9uMC54bWxQSwUGAAAAAAIAAgB5AAAAcAAAAAAA"}"#,
    ),
    (
        "freecut",
        "gearup-media",
        "media.split_plan",
        r#"{"cutRatios":[0.5]}"#,
    ),
    (
        "floorplan",
        "gearup-floorplan",
        "floorplan.vectorize",
        r#"{"bytes_base64":"iVBORw0KGgoAAAANSUhEUgAAAAgAAAAGCAAAAADbboAnAAAAFklEQVR4nGP4DwUM/xkYMBkggMyAAgCcwx/hrEAcqgAAAABJRU5ErkJggg=="}"#,
    ),
    (
        "redesign",
        "gearup-landing-validator",
        "landing.validate",
        r#"{"kind":"html","bytesBase64":"PCFkb2N0eXBlIGh0bWw+PGh0bWwgbGFuZz0ia28iPjxoZWFkPjx0aXRsZT5UPC90aXRsZT48L2hlYWQ+PGJvZHk+PG1haW4+PGltZyBzcmM9ImRhdGE6aW1hZ2Uvd2VicDtiYXNlNjQsVWtsR1Job0FBQUJYUlVKUVZsQTRUQTBBQUFBdkFBQUFFTTFWSUNJQ0VSRUpBQT09IiBhbHQ9IiI+PC9tYWluPjwvYm9keT48L2h0bWw+"}"#,
    ),
];

fn engines_check() -> Check {
    const ID: &str = "engines";
    let answers = |name: &str, request: &str| {
        let tool = local_engines::TOOLS.iter().find(|tool| tool.name == name)?;
        let reply = local_engines::run(tool, serde_json::from_str(request).ok()?).ok()?;
        (reply["ok"] == true).then_some(())
    };
    let engines: Vec<_> = PROBES
        .iter()
        .map(|(name, engine, tool, request)| {
            let ready = answers(tool, request).is_some();
            json!({"name":name,"engine":engine,"ready":ready})
        })
        .collect();
    let check = if engines.iter().all(|engine| engine["ready"] == true) {
        Check::new(ID, Status::Pass, "All 4 local engines answer")
    } else {
        Check::new(ID, Status::Fail, "A local engine does not answer").fix("Install gearup again")
    };
    check.details(json!({"engines":engines}))
}
