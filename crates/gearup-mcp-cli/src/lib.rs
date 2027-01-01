#![forbid(unsafe_code)]

mod action_files;
pub mod cli;
mod credentials;
mod doctor;
pub mod local_engines;
pub mod mcp_server;
mod oauth;
pub mod registry_sync;
mod remote_app;
pub mod remote_bridge;
mod safe_file;
pub mod session;
pub mod whoami;

use serde_json::{Value, json};
use std::{
    fmt::{self, Display, Formatter},
    fs::File,
    io::Read,
    path::Path,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, serde::Deserialize)]
pub struct GatewayError {
    code: i64,
    message: String,
    data: Option<Value>,
    /// The HTTP status of the answer to a JSON-RPC request, or of any answer that is not a success.
    #[serde(skip)]
    http_status: Option<u16>,
}

impl GatewayError {
    /// Whether the gateway accepted the JSON-RPC request but has no such method. The same code with
    /// any other HTTP status, such as 401, says nothing about the method.
    fn lacks_method(&self) -> bool {
        self.code == -32601
            && self
                .http_status
                .is_some_and(|status| (200..300).contains(&status))
    }
}

#[derive(Debug)]
pub enum Error {
    Local(String),
    Gateway(Box<GatewayError>),
    /// The gateway turned the stored login down, and renewing it did not help. `gateway` is what it
    /// said in JSON-RPC, if it did.
    LoginRefused {
        http_status: u16,
        gateway: Option<Box<GatewayError>>,
    },
    /// The account must pick one of these roles or scopes.
    Choice {
        reason: &'static str,
        roles: Vec<whoami::RoleEntry>,
    },
    /// The sign-in service refused. `code` is one of its documented codes, never its own words.
    OAuth {
        reason: &'static str,
        code: Option<&'static str>,
    },
}

impl Display for GatewayError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GatewayError {}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(reason) => f.write_str(reason),
            Self::Gateway(error) => error.fmt(f),
            Self::LoginRefused { .. } => f.write_str("LOGIN_REQUIRED"),
            Self::Choice { reason, .. } | Self::OAuth { reason, code: None } => f.write_str(reason),
            Self::OAuth {
                reason,
                code: Some(code),
            } => write!(f, "{reason} ({code})"),
        }
    }
}

impl std::error::Error for Error {}

impl From<&str> for Error {
    fn from(reason: &str) -> Self {
        Self::Local(reason.to_owned())
    }
}

pub fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    read_opened(File::open(path).map_err(|_| "INPUT_OPEN_FAILED")?, limit)
}

/// Reads a file that is already open, so what was checked is also what is read.
pub(crate) fn read_opened(file: File, limit: usize) -> Result<Vec<u8>> {
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
    {
        return Err("INVALID_FILE_OR_SIZE".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT_READ_FAILED")?;
    if bytes.len() > limit {
        return Err("INPUT_TOO_LARGE".into());
    }
    Ok(bytes)
}

pub fn failure(error: impl Into<Error>) -> Value {
    let mut choices = None;
    let mut oauth_code = None;
    let mut refusal = None;
    let reason = match error.into() {
        Error::Gateway(e) => {
            return json!({"ok":false,"error":e.message,"message":e.message,"code":e.code,"data":e.data});
        }
        ref error @ Error::LoginRefused {
            http_status,
            ref gateway,
        } => {
            refusal = Some((
                http_status,
                gateway
                    .as_ref()
                    .map(|e| json!({"code":e.code,"message":e.message,"data":e.data})),
            ));
            error.to_string()
        }
        Error::Choice { reason, roles } => {
            choices = Some(roles);
            reason.to_owned()
        }
        Error::OAuth { reason, code } => {
            oauth_code = code;
            reason.to_owned()
        }
        Error::Local(reason) => reason,
    };
    let detail = match reason.as_str() {
        "SYNC_REQUIRED" => {
            "Nothing is synced for this login. Run 'gearup login --server <url>' or 'gearup sync --server <url>'"
        }
        "OUTPUT_PATH_REFUSED" => {
            "The output is a folder or device, or a link is in its path. Name a regular file by its real path"
        }
        "OUTPUT_DIRECTORY_MISSING" => "The folder of the output file does not exist",
        "FOLDER_NOT_SUPPORTED" => {
            "The system cannot keep this folder in place while it is used, as on some network and USB drives. Nothing in it was opened or saved. Use a folder on a local disk"
        }
        "FILE_SIZE_MISMATCH" | "FILE_SHA256_MISMATCH" => {
            "The file does not match its announced size or SHA-256. Nothing was saved"
        }
        "INVALID_ATTACHMENT" => "Write --attach as <dot.path>=<local-file>",
        "ATTACHMENT_REFUSED" => {
            "The attachment is a folder or device, or a link is in its path. Name a regular file by its real path"
        }
        "ATTACHMENT_TOO_LARGE" => "An attachment may have at most 5 MiB",
        "ATTACHMENT_CONFLICT" => "The input already has a value at the path of the attachment",
        "EDITOR_ORIGIN_MISMATCH" => {
            "The server named an editor address on a different origin. Nothing was opened"
        }
        "OWNER_REQUIRED" => {
            "This needs the company's owner. Switch to a company you own, or sync a supplier with --supplier-access owner"
        }
        "SUPPORTER_LANE_REQUIRED" => "Sync with --lane and --lane-id for this action",
        "DELEGATED_WORKSPACE_REQUIRED" => "Sync with --delegated-workspace <id>",
        "TOKEN_ORIGIN_REQUIRED" | "TOKEN_ORIGIN_MISMATCH" => {
            "Re-authenticate and set GEARUP_TOKEN_ORIGIN to the gateway origin"
        }
        "LOGIN_REQUIRED" => "The stored login has ended. Run 'gearup login --server <url>' again",
        "LOGIN_CHANGED" => {
            "Somebody signed in while this command was starting, so it stopped. Run it again to use the new login"
        }
        "LOGIN_DENIED" => "The sign-in was cancelled or refused in the browser",
        "LOGIN_TIMEOUT" => "Nobody signed in in time. Run 'gearup login' again",
        "LOGIN_ORIGIN_MISMATCH" => {
            "The server names a sign-in address on a different origin. Nothing was sent there"
        }
        "LOGIN_NOT_SUPPORTED" => "This server has no browser sign-in. Use GEARUP_TOKEN instead",
        "LOGIN_EXCHANGE_FAILED" => "The server did not accept the sign-in. Nothing was saved",
        "TOKEN_ENV_CONFLICT" => {
            "GEARUP_TOKEN takes precedence over a stored login. Unset it before 'gearup login'"
        }
        "INVALID_CREDENTIALS" | "CREDENTIALS_UNAVAILABLE" => {
            "The stored login cannot be used. Run 'gearup login --server <url>' or 'gearup logout'"
        }
        "CREDENTIALS_DIRECTORY_UNSAFE" => {
            "Everybody can write to the folder of the credentials file. Choose a private folder"
        }
        "CREDENTIALS_PATH_CONFLICT" => {
            "GEARUP_CREDENTIALS_FILE and GEARUP_SESSION_FILE must be different files"
        }
        "NO_AUTHORIZED_ROLE" => "This account has no GearUp role that MCP can use",
        "ROLE_SELECTION_REQUIRED" => "Choose one of the listed roles with --role",
        "ROLE_NOT_AUTHORIZED" => "This account does not hold that role. Choose a listed role",
        "SCOPE_SELECTION_REQUIRED" => {
            "Choose a listed scope with --role and --company, --supplier, or --lane and --lane-id"
        }
        "SCOPE_NOT_AUTHORIZED" => "This account cannot use that scope. Choose a listed one",
        "REMOTE_UNAVAILABLE" => {
            "GearUp Remote is switched off or has no released installer for this role. Try again later"
        }
        "REMOTE_ARTIFACT_ROLE_MISMATCH" => {
            "The gateway named an installer that does not belong to this role. Nothing was downloaded"
        }
        "REMOTE_SHA256_MISMATCH" => {
            "The installer does not match the announced SHA-256. Nothing was saved"
        }
        "SERVER_REQUIRED" => "Name the server with --server <url>, or run 'gearup login' first",
        "SWITCH_TARGET_REQUIRED" => {
            "Name a role, company, supplier, lane or delegated workspace to switch to"
        }
        _ => return json!({"ok":false,"error":reason}),
    };
    let mut value = json!({"ok":false,"error":reason,"detail":detail});
    if let Some(roles) = choices {
        value["roles"] = json!(roles);
    }
    if let Some(code) = oauth_code {
        value["oauthError"] = json!(code);
    }
    if let Some((http_status, gateway)) = refusal {
        value["httpStatus"] = json!(http_status);
        value["gatewayError"] = json!(gateway);
    }
    value
}

pub fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::Local(format!("INVALID_FIELD_{key}")))
}

#[test]
fn errors_display_their_code_and_keep_their_json() {
    let gateway = || GatewayError {
        code: -32001,
        message: "EDITOR_REVISION_CONFLICT".into(),
        data: None,
        http_status: None,
    };
    let oauth = |code| Error::OAuth {
        reason: "LOGIN_DENIED",
        code,
    };
    for (error, shown, code) in [
        ("SYNC_REQUIRED".into(), "SYNC_REQUIRED", "SYNC_REQUIRED"),
        (
            Error::Gateway(Box::new(gateway())),
            "EDITOR_REVISION_CONFLICT",
            "EDITOR_REVISION_CONFLICT",
        ),
        (
            Error::Choice {
                reason: "ROLE_SELECTION_REQUIRED",
                roles: vec![],
            },
            "ROLE_SELECTION_REQUIRED",
            "ROLE_SELECTION_REQUIRED",
        ),
        (
            Error::LoginRefused {
                http_status: 401,
                gateway: Some(Box::new(gateway())),
            },
            "LOGIN_REQUIRED",
            "LOGIN_REQUIRED",
        ),
        (oauth(None), "LOGIN_DENIED", "LOGIN_DENIED"),
        (
            oauth(Some("access_denied")),
            "LOGIN_DENIED (access_denied)",
            "LOGIN_DENIED",
        ),
    ] {
        let error: Box<Error> = Box::new(error);
        let shared: &dyn std::error::Error = &error;
        assert_eq!(shared.to_string(), shown);
        assert_eq!(failure(*error)["error"], code);
    }
    assert_eq!(gateway().to_string(), "EDITOR_REVISION_CONFLICT");
}
