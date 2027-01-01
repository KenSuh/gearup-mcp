//! 역할별 GearUp Remote 설치파일의 조회, 검증 다운로드와 실행 안내.
use crate::{
    Error, Result, failure,
    local_engines::{create_output_dir, open_output_dir, output_dir},
    remote_bridge::{self, Gateway},
    safe_file::{Fault, Folder},
    session::{Role, Session},
};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    io::{self, Write},
    process::{Command, Stdio},
    time::Duration,
};

const SESSION_PATH: &str = "/remote/session";
const MAX_INSTALLER_BYTES: u64 = 256 * 1024 * 1024;
/// Where MCP downloads go beneath GEARUP_FILE_ROOT unless the caller names a folder.
const MCP_FOLDER: &str = "gearup-remote";

/// The one installer that a role may use. The gateway's answer has to agree with it.
struct Installer {
    remote_role: &'static str,
    artifact_kind: &'static str,
    file_name: &'static str,
    download_path: &'static str,
}

const HOST: Installer = Installer {
    remote_role: "host",
    artifact_kind: "portable",
    file_name: "GearUpRemote.exe",
    download_path: "/downloads/remote/win-x64/GearUpRemote.exe",
};

const CONTROLLER: Installer = Installer {
    remote_role: "controller",
    artifact_kind: "setup",
    file_name: "GearUpRemote.Setup.exe",
    download_path: "/downloads/remote/win-x64/GearUpRemote.Setup.exe",
};

impl Installer {
    fn of(role: Role) -> &'static Self {
        match role {
            Role::Demand | Role::Supplier => &HOST,
            Role::Supporter | Role::Admin => &CONTROLLER,
        }
    }
}

/// The page that a person of this role opens. It is never `/remote/host`, which refuses a visit
/// without the values that only the app adds.
fn launch_path(role: Role) -> &'static str {
    match role {
        Role::Demand | Role::Supplier | Role::Supporter => "/remote/launch",
        Role::Admin => "/admin",
    }
}

/// What the gateway says about the installer. Details may be missing while it is unavailable.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleaseInfo {
    enabled: bool,
    available: bool,
    role: Role,
    remote_role: Option<String>,
    artifact_kind: Option<String>,
    file_name: Option<String>,
    download_path: Option<String>,
    launch_path: Option<String>,
    version: Option<String>,
    sha256: Option<String>,
    authenticode_publisher: Option<String>,
    next_step: Option<String>,
}

impl ReleaseInfo {
    fn parse(value: Value, role: Role) -> Result<Self> {
        let info: Self = serde_json::from_value(value).map_err(|_| "INVALID_REMOTE_INFO")?;
        let expected = Installer::of(role);
        let agrees = [
            (&info.remote_role, expected.remote_role),
            (&info.artifact_kind, expected.artifact_kind),
            (&info.file_name, expected.file_name),
            (&info.download_path, expected.download_path),
            (&info.launch_path, launch_path(role)),
        ]
        .into_iter()
        .all(|(told, expected)| match told {
            Some(told) => told == expected,
            None => !info.ready(),
        });
        if info.role != role || !agrees {
            return Err("REMOTE_ARTIFACT_ROLE_MISMATCH".into());
        }
        if info.ready() {
            info.digest()?;
        }
        Ok(info)
    }

    fn ready(&self) -> bool {
        self.enabled && self.available
    }

    /// The lowercase SHA-256 that the installer must have.
    fn digest(&self) -> Result<String> {
        if !self.ready() {
            return Err("REMOTE_UNAVAILABLE".into());
        }
        self.sha256
            .as_deref()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| "REMOTE_SHA256_INVALID".into())
    }

    /// Every URL is built on the synced server, never taken from the answer.
    fn describe(&self, server: &str) -> Value {
        let installer = Installer::of(self.role);
        let launch_path = launch_path(self.role);
        json!({
            "ok":true,
            "enabled":self.enabled,
            "available":self.available,
            "role":self.role,
            "remoteRole":installer.remote_role,
            "artifactKind":installer.artifact_kind,
            "fileName":installer.file_name,
            "downloadPath":installer.download_path,
            "downloadUrl":format!("{server}{}", installer.download_path),
            "version":self.version,
            "sha256":self.sha256.as_ref().map(|s| s.to_ascii_lowercase()),
            "authenticodePublisher":self.authenticode_publisher,
            "launchPath":launch_path,
            "launchUrl":format!("{server}{launch_path}"),
            "sessionPath":SESSION_PATH,
            "sessionUrl":format!("{server}{SESSION_PATH}"),
            "manualConsentRequired":true,
            "nextStep":self.next_step,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoOptions {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DownloadOptions {
    out_dir: Option<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LaunchOptions {
    out_dir: Option<String>,
}

/// An operation on the installer of the current role. None of them starts a process.
pub(crate) enum Operation {
    Info,
    Download { out_dir: String, force: bool },
    LaunchGuide { out_dir: Option<String> },
}

impl Operation {
    /// The operation behind a tool name, or `None` if the name belongs to something else.
    pub(crate) fn parse(name: &str, args: &Value, mcp: bool) -> Result<Option<Self>> {
        fn options<'a, T: Deserialize<'a>>(args: &'a Value) -> Result<T> {
            T::deserialize(args).map_err(|_| "INVALID_ARGUMENTS".into())
        }
        let default_dir = || if mcp { MCP_FOLDER } else { "." }.to_owned();
        Ok(Some(match name {
            "gearup.remote_info" => {
                let NoOptions {} = options(args)?;
                Self::Info
            }
            "gearup.remote_download" => {
                let DownloadOptions { out_dir, force } = options(args)?;
                let out_dir = out_dir.unwrap_or_else(default_dir);
                // Refuse a folder outside the root before anything is sent.
                open_output_dir(&out_dir, mcp)?;
                Self::Download { out_dir, force }
            }
            "gearup.remote_launch_guide" => {
                let LaunchOptions { out_dir } = options(args)?;
                // Without a file root there is no default folder to look in, but still a guide.
                let out_dir = match out_dir {
                    None if mcp && std::env::var_os("GEARUP_FILE_ROOT").is_none() => None,
                    out_dir => Some(out_dir.unwrap_or_else(default_dir)),
                };
                if let Some(dir) = &out_dir {
                    open_output_dir(dir, mcp)?;
                }
                Self::LaunchGuide { out_dir }
            }
            _ => return Ok(None),
        }))
    }

    /// Runs the operation on `info`, the gateway's answer to `remote.download_info`.
    pub(crate) async fn run(
        self,
        gateway: &mut Gateway,
        session: &Session,
        info: Value,
        mcp: bool,
    ) -> Result<Value> {
        let info = ReleaseInfo::parse(info, session.role)?;
        match self {
            Self::Info => Ok(info.describe(&session.server)),
            Self::Download { out_dir, force } => {
                download(gateway, session, &info, &out_dir, force, mcp).await
            }
            Self::LaunchGuide { out_dir } => {
                launch_guide(session, &info, out_dir.as_deref(), mcp).await
            }
        }
    }
}

async fn download(
    gateway: &mut Gateway,
    session: &Session,
    info: &ReleaseInfo,
    out_dir: &str,
    force: bool,
    mcp: bool,
) -> Result<Value> {
    let sha256 = info.digest()?;
    let installer = Installer::of(session.role);
    let name = OsStr::new(installer.file_name);
    let path = output_dir(out_dir, mcp)?.join(name);
    let already_verified = !force && {
        let folder = open_output_dir(out_dir, mcp)?;
        inspect(folder.as_ref(), name, &sha256).await? == LocalFile::Verified
    };
    if !already_verified {
        let release =
            remote_bridge::release_location(gateway, installer.download_path, &sha256).await?;
        // The folder stays open until the file has its name, so nothing can take its place.
        let folder = create_output_dir(out_dir, mcp)?;
        // Dropping the temporary file deletes it, so no failure below leaves anything behind.
        let mut file = folder
            .temporary()
            .map_err(|fault| refused(fault, "OUTPUT_CREATE_FAILED"))?;
        let mut hash = Sha256::new();
        remote_bridge::download_release(gateway.server(), release, MAX_INSTALLER_BYTES, |chunk| {
            hash.update(chunk);
            file.write_all(chunk)
        })
        .await?;
        if format!("{:x}", hash.finalize()) != sha256 {
            return Err("REMOTE_SHA256_MISMATCH".into());
        }
        file.as_file()
            .sync_all()
            .map_err(|_| "OUTPUT_WRITE_FAILED")?;
        folder
            .persist(file, name)
            .map_err(|fault| refused(fault, "OUTPUT_REPLACE_FAILED"))?;
    }
    let mut value = info.describe(&session.server);
    value["path"] = json!(path.display().to_string());
    value["sha256"] = json!(sha256);
    value["alreadyVerified"] = json!(already_verified);
    value["nextStep"] = json!(next_step(LocalFile::Verified));
    Ok(value)
}

fn refused(fault: Fault, failed: &'static str) -> &'static str {
    match fault {
        Fault::Link => "PATH_OUTSIDE_ROOT",
        Fault::Unanchored => "FOLDER_NOT_SUPPORTED",
        _ => failed,
    }
}

async fn launch_guide(
    session: &Session,
    info: &ReleaseInfo,
    out_dir: Option<&str>,
    mcp: bool,
) -> Result<Value> {
    let sha256 = info.digest()?;
    let name = OsStr::new(Installer::of(session.role).file_name);
    let (path, folder) = match out_dir {
        Some(dir) => (
            Some(output_dir(dir, mcp)?.join(name)),
            open_output_dir(dir, mcp)?,
        ),
        None => (None, None),
    };
    let local = inspect(folder.as_ref(), name, &sha256).await?;
    let mut value = info.describe(&session.server);
    value["installer"] = json!({
        "path":path.map(|p| p.display().to_string()),
        "verified":local == LocalFile::Verified,
        "state":match local {
            LocalFile::Verified => "verified",
            LocalFile::Different => "different",
            LocalFile::Missing => "missing",
        },
    });
    value["serverNextStep"] = value["nextStep"].take();
    value["nextStep"] = json!(next_step(local));
    Ok(value)
}

#[derive(Clone, Copy, PartialEq)]
enum LocalFile {
    Verified,
    /// A file is there, but it is not the current release.
    Different,
    Missing,
}

fn next_step(local: LocalFile) -> &'static str {
    match local {
        LocalFile::Verified => {
            "Start the installer yourself on a Windows PC and check that Windows names the publisher in authenticodePublisher. Then open launchUrl signed in with this role. The person at the supported PC must accept the session. Nothing was started."
        }
        LocalFile::Different | LocalFile::Missing => {
            "Download the installer first with 'gearup remote download' or gearup.remote_download. Then start it yourself on a Windows PC and open launchUrl signed in with this role. Nothing was started."
        }
    }
}

/// Compares the file with the expected digest. A symbolic link is never the verified installer.
async fn inspect(folder: Option<&Folder>, name: &OsStr, sha256: &str) -> Result<LocalFile> {
    let mut file = match folder.map(|folder| folder.open_file(name)) {
        Some(Ok(file)) => file,
        None | Some(Err(Fault::Missing)) => return Ok(LocalFile::Missing),
        Some(Err(Fault::Unanchored)) => return Err("FOLDER_NOT_SUPPORTED".into()),
        Some(Err(Fault::Failed)) => return Err("INPUT_READ_FAILED".into()),
        Some(Err(Fault::Link | Fault::WrongKind)) => return Ok(LocalFile::Different),
    };
    if file.metadata().map_err(|_| "INPUT_READ_FAILED")?.len() > MAX_INSTALLER_BYTES {
        return Ok(LocalFile::Different);
    }
    let digest = tokio::task::spawn_blocking(move || -> io::Result<String> {
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        Ok(format!("{:x}", hash.finalize()))
    })
    .await
    .map_err(|_| "INPUT_READ_FAILED")?
    .map_err(|_| "INPUT_READ_FAILED")?;
    Ok(if digest == sha256 {
        LocalFile::Verified
    } else {
        LocalFile::Different
    })
}

/// Opens the launch page of a guide in the default browser. Only `gearup remote launch --open`
/// calls this. MCP tools have no way to reach it.
pub(crate) async fn open_launch_page(mut guide: Value) -> Value {
    let opened = match guide["launchUrl"].as_str() {
        Some(url) => open_in_browser(url).await,
        None => Err("INVALID_URL".into()),
    };
    match opened {
        Ok(()) => guide["opened"] = json!(true),
        Err(error) => return failure(error),
    }
    guide
}

async fn open_in_browser(url: &str) -> Result<()> {
    remote_bridge::server_url(url)?;
    // `cmd` reads characters such as & and % even inside a separate argument.
    if !url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
    {
        return Err("UNSAFE_URL".into());
    }
    if cfg!(target_os = "windows") {
        // The empty argument is the window title that `start` expects first.
        start_browser("cmd", &["/C", "start", ""], url).await
    } else {
        start_browser(LAUNCHER, &[], url).await
    }
}

const LAUNCHER: &str = if cfg!(target_os = "macos") {
    "open"
} else {
    "xdg-open"
};

/// Opens the editor in the answer to `editor.open`, if it is on the very origin of `server`. Only
/// `gearup editor open --open` calls this. MCP tools have no way to reach it.
pub(crate) async fn open_editor_page(server: &str, mut editor: Value) -> Result<Value> {
    let address = editor["sessionUrl"].as_str().ok_or("INVALID_URL")?;
    let page = remote_bridge::url(address)?;
    if page.origin().ascii_serialization() != remote_bridge::origin_of(server)? {
        return Err("EDITOR_ORIGIN_MISMATCH".into());
    }
    open_page_with_query(&page).await?;
    editor["opened"] = json!(true);
    Ok(editor)
}

/// Opens the sign-in page of `gearup login` or an editor. Their query needs & and %, so on Windows
/// it goes to a program that does not interpret them.
pub(crate) async fn open_page_with_query(url: &Url) -> Result<()> {
    if cfg!(target_os = "windows") {
        start_browser("rundll32", &["url.dll,FileProtocolHandler"], url.as_str()).await
    } else {
        start_browser(LAUNCHER, &[], url.as_str()).await
    }
}

async fn start_browser(program: &str, args: &[&str], url: &str) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "BROWSER_OPEN_FAILED")?;
    // Some launchers stay alive as long as the browser does, so only an early failure counts.
    for _ in 0..30 {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
            Ok(Some(_)) | Err(_) => return Err(Error::from("BROWSER_OPEN_FAILED")),
        }
    }
    Ok(())
}
