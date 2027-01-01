//! 브라우저 로그인으로 받은 토큰을 소유자만 읽는 파일에 origin 별로 묶어 보관한다.
use crate::{Result, read_file, remote_bridge::origin_of, session};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const FILE_LIMIT: usize = 1024 * 1024;
/// A token this close to its end is renewed before it is used.
const EXPIRY_MARGIN_SECS: u64 = 60;
const LOCK_RETRY: Duration = Duration::from_millis(50);
/// Longer than one token request may take, so a waiting process outlasts the one that renews.
const LOCK_ATTEMPTS: u32 = 800;

/// A stored login. It has no `Debug`, so its tokens cannot end up in a message by accident.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Credentials {
    /// Names this sign-in. A renewal keeps it, and another sign-in gets another one.
    pub(crate) login_id: String,
    /// The address the user signed in to, with its path. Tokens are bound to `origin`, not to this.
    pub(crate) server: String,
    /// The only origin that may receive these tokens.
    pub(crate) origin: String,
    pub(crate) token_endpoint: String,
    pub(crate) client_id: String,
    pub(crate) access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_at_epoch_secs: u64,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// GEARUP_CREDENTIALS_FILE, or `credentials.json` beside the session file.
fn path() -> Result<PathBuf> {
    let session = session::path();
    let path = match env::var_os("GEARUP_CREDENTIALS_FILE").filter(|p| !p.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => match &session {
            Ok(session) => session.with_file_name("credentials.json"),
            Err(_) => return Err("CREDENTIALS_PATH_REQUIRED".into()),
        },
    };
    if session.is_ok_and(|session| session == path) {
        return Err("CREDENTIALS_PATH_CONFLICT".into());
    }
    Ok(path)
}

fn folder(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Creates the folder for the credentials, so a login fails before the browser opens and not after.
pub(crate) fn prepare() -> Result<()> {
    let path = path()?;
    let dir = folder(&path);
    let existed = dir.is_dir();
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|_| "CREDENTIALS_DIRECTORY_FAILED")?;
    restrict(dir, existed)
}

/// Keeps GearUp's own folder private. A folder that the user shares with other things keeps its
/// mode, but one that everybody can write to is refused.
#[cfg(unix)]
fn restrict(dir: &Path, existed: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !existed || dir.file_name().is_some_and(|name| name == ".gearup") {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| "CREDENTIALS_DIRECTORY_FAILED")?;
    }
    let mode = fs::metadata(dir)
        .map_err(|_| "CREDENTIALS_DIRECTORY_FAILED")?
        .permissions()
        .mode();
    if mode & 0o002 != 0 {
        return Err("CREDENTIALS_DIRECTORY_UNSAFE".into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_: &Path, _: bool) -> Result<()> {
    Ok(())
}

/// Held while the credentials are replaced. A refresh token may work only once, so two processes
/// must not renew with the same one.
pub(crate) struct Lock {
    _file: File,
}

/// Waits without blocking the thread: the holder can be another request of this same process.
pub(crate) async fn lock() -> Result<Lock> {
    let mut path = path()?.into_os_string();
    path.push(".lock");
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).map_err(|_| "CREDENTIALS_LOCK_FAILED")?;
    for _ in 0..LOCK_ATTEMPTS {
        match file.try_lock() {
            Ok(()) => return Ok(Lock { _file: file }),
            Err(TryLockError::WouldBlock) => tokio::time::sleep(LOCK_RETRY).await,
            Err(TryLockError::Error(_)) => return Err("CREDENTIALS_LOCK_FAILED".into()),
        }
    }
    Err("CREDENTIALS_BUSY".into())
}

impl Credentials {
    fn load() -> Result<Option<Self>> {
        let path = path()?;
        match path.try_exists() {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(_) => return Err("CREDENTIALS_UNAVAILABLE".into()),
        }
        let bytes = read_file(&path, FILE_LIMIT).map_err(|_| "CREDENTIALS_UNAVAILABLE")?;
        let login: Self = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CREDENTIALS")?;
        // An edited file must not send the tokens somewhere else.
        if ![&login.token_endpoint, &login.server]
            .into_iter()
            .all(|address| origin_of(address).is_ok_and(|origin| origin == login.origin))
        {
            return Err("INVALID_CREDENTIALS".into());
        }
        Ok(Some(login))
    }

    /// The stored login for `origin`. A login for any other origin does not exist here.
    pub(crate) fn for_origin(origin: &str) -> Result<Option<Self>> {
        Ok(Self::load()?.filter(|login| login.origin == origin))
    }

    pub(crate) fn expires_soon(&self) -> bool {
        self.expires_at_epoch_secs <= now().saturating_add(EXPIRY_MARGIN_SECS)
    }

    pub(crate) fn save(&self, _held: &Lock) -> Result<()> {
        let path = path()?;
        let mut tmp =
            NamedTempFile::new_in(folder(&path)).map_err(|_| "CREDENTIALS_WRITE_FAILED")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| "CREDENTIALS_WRITE_FAILED")?;
        }
        serde_json::to_writer(&mut tmp, self).map_err(|_| "CREDENTIALS_WRITE_FAILED")?;
        tmp.flush()
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| "CREDENTIALS_WRITE_FAILED")?;
        tmp.persist(path).map_err(|_| "CREDENTIALS_WRITE_FAILED")?;
        Ok(())
    }
}

/// The server of the stored login. GEARUP_TOKEN replaces the login, so then there is none.
pub(crate) fn login_server() -> Result<Option<String>> {
    if env::var_os("GEARUP_TOKEN").is_some() {
        return Ok(None);
    }
    Ok(Credentials::load()?.map(|login| login.server))
}

/// Which sign-in is stored now, if a usable one is.
pub(crate) fn login_id() -> Option<String> {
    Some(Credentials::load().ok()??.login_id)
}

/// Deletes the stored login, even one that can no longer be read.
pub(crate) async fn remove() -> Result<()> {
    let path = path()?;
    if missing(&path) {
        return Ok(());
    }
    let _held = lock().await?;
    match fs::remove_file(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err("CREDENTIALS_REMOVE_FAILED".into()),
        _ => Ok(()),
    }
}

/// Whether nothing is at `path`, not even a broken link.
pub(crate) fn missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound)
}
