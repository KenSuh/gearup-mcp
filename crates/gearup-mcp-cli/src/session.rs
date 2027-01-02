use crate::{
    Error, Result,
    credentials::{self, Credentials, Stored, missing},
    read_file,
    registry_sync::Manifest,
    remote_bridge::Gateway,
    whoami::WhoAmI,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Demand,
    Supplier,
    Supporter,
    Admin,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Demand => "demand",
            Self::Supplier => "supplier",
            Self::Supporter => "supporter",
            Self::Admin => "admin",
        }
    }
}

/// Supporter lanes a session can hold. Enrollment that is pending or has ended only reaches
/// `any_supporter` actions.
pub const LANES: [&str; 4] = [
    "association_head",
    "association_member",
    "individual_or_business",
    "pending_enrollment",
];

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, clap::Args)]
#[serde(rename_all = "camelCase")]
pub struct Scope {
    #[arg(long, alias = "tenant-id")]
    pub company: Option<String>,
    #[arg(long, value_parser = ["owner", "delegate"])]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demand_access: Option<String>,
    #[arg(long, alias = "active-supplier-code")]
    pub supplier: Option<String>,
    #[arg(long,value_parser=["owner","staff"])]
    pub supplier_access: Option<String>,
    #[arg(long, alias = "supporter-lane", value_parser = LANES)]
    pub lane: Option<String>,
    #[arg(
        long,
        requires = "lane",
        help = "Association or business ID for the selected lane"
    )]
    pub lane_id: Option<String>,
    #[arg(long, help = "Delegated supplier workspace ID for a supporter")]
    pub delegated_workspace: Option<String>,
    /// The narrower access the user asked for on this company or supplier. The access fields follow
    /// the gateway but never exceed it. Only the user lifts it, or leaving the company.
    #[arg(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_cap: Option<String>,
}

impl Scope {
    /// Settles the access cap of this newly chosen scope and applies it. An access named in
    /// `wanted` decides. Otherwise the cap in `saved` holds on the company it was saved for. A cap
    /// saved without a company belongs to none.
    pub(crate) fn settle_cap(&mut self, wanted: &Self, saved: Option<&Self>) {
        fn selected(scope: &Scope) -> Option<&str> {
            scope.company.as_deref().or(scope.supplier.as_deref())
        }
        let held = saved
            .filter(|s| selected(s).is_some() && selected(s) == selected(self))
            .and_then(|s| s.access_cap.as_deref());
        let cap = wanted.access().or(held).map(str::to_owned);
        self.access_cap = None;
        match cap.as_deref() {
            Some("delegate") => self.demand_access.clone_from(&cap),
            Some("staff") => self.supplier_access.clone_from(&cap),
            _ => return,
        }
        self.access_cap = cap;
    }

    /// This selection without an access, for callers that did not hear one from the user.
    pub(crate) fn without_access(&self) -> Self {
        Self {
            demand_access: None,
            supplier_access: None,
            access_cap: None,
            ..self.clone()
        }
    }

    /// Fills what this scope leaves out from `saved`. An access or a lane ID only follows the
    /// company or lane it was saved for.
    pub(crate) fn inherit(mut self, saved: &Self) -> Self {
        fn fill(
            (key, value): (&mut Option<String>, &mut Option<String>),
            (saved_key, saved_value): (&Option<String>, &Option<String>),
        ) {
            if key.is_none() || key == saved_key {
                key.clone_from(saved_key);
                if value.is_none() {
                    value.clone_from(saved_value);
                }
            }
        }
        fill(
            (&mut self.company, &mut self.demand_access),
            (&saved.company, &saved.demand_access),
        );
        fill(
            (&mut self.supplier, &mut self.supplier_access),
            (&saved.supplier, &saved.supplier_access),
        );
        fill(
            (&mut self.lane, &mut self.lane_id),
            (&saved.lane, &saved.lane_id),
        );
        if self.delegated_workspace.is_none() {
            self.delegated_workspace
                .clone_from(&saved.delegated_workspace);
        }
        self
    }

    /// The access on the selected company or supplier.
    pub(crate) fn access(&self) -> Option<&str> {
        self.demand_access
            .as_deref()
            .or(self.supplier_access.as_deref())
    }

    pub fn cookie(&self, role: Role) -> Result<Option<String>> {
        if ((self.company.is_some() || self.demand_access.is_some()) && role != Role::Demand)
            || ((self.supplier.is_some() || self.supplier_access.is_some())
                && role != Role::Supplier)
            || ((self.lane.is_some()
                || self.lane_id.is_some()
                || self.delegated_workspace.is_some())
                && role != Role::Supporter)
        {
            return Err("CROSS_ROLE_FORBIDDEN".into());
        }
        for value in [
            &self.company,
            &self.supplier,
            &self.lane,
            &self.lane_id,
            &self.delegated_workspace,
        ]
        .into_iter()
        .flatten()
        {
            if value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))
            {
                return Err("INVALID_SCOPE".into());
            }
        }
        let (name, value) = if let Some(id) = &self.company {
            ("gearup_active_tenant", id.clone())
        } else if let Some(id) = &self.supplier {
            ("gearup_active_supplier", id.clone())
        } else if let (Some(lane), Some(id)) = (&self.lane, &self.lane_id) {
            ("gearup_mcp_lane", format!("{lane}:{id}"))
        } else {
            return Ok(None);
        };
        Ok(Some(format!("{name}={value}")))
    }
}

/// What `gearup switch` and `gearup.switch_context` can change.
#[derive(Default, PartialEq, Deserialize, clap::Args)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SwitchTarget {
    #[arg(long, help = "Role to switch to. Keeps the current role if omitted")]
    pub role: Option<Role>,
    #[arg(long, alias = "tenant-id")]
    pub company: Option<String>,
    #[arg(long, alias = "active-supplier-code")]
    pub supplier: Option<String>,
    #[arg(long, alias = "supporter-lane", value_parser = LANES)]
    pub lane: Option<String>,
    #[arg(
        long,
        requires = "lane",
        help = "Needed only if you have several lanes of that kind"
    )]
    pub lane_id: Option<String>,
    #[arg(long, help = "Delegated supplier workspace ID for a supporter")]
    pub delegated_workspace: Option<String>,
}

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_origin: Option<String>,
    /// The stored login that this was synced with. None if GEARUP_TOKEN or no login was used.
    /// Saving sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_id: Option<String>,
    pub role: Role,
    pub scope: Scope,
    pub manifest: Manifest,
    /// Roles and scopes the account could switch to when the gateway last listed them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_context: Option<WhoAmI>,
}

pub(crate) fn path() -> Result<PathBuf> {
    locate(|key| env::var_os(key), cfg!(windows)).ok_or("SESSION_PATH_REQUIRED".into())
}

/// GEARUP_SESSION_FILE, or `.gearup/session.json` in the home folder. An empty variable counts as
/// not set. Windows usually has no HOME, only USERPROFILE.
fn locate(var: impl Fn(&str) -> Option<OsString>, windows: bool) -> Option<PathBuf> {
    let var = |key| var(key).filter(|value| !value.is_empty());
    if let Some(file) = var("GEARUP_SESSION_FILE") {
        return Some(file.into());
    }
    let home = match var("HOME") {
        None if windows => var("USERPROFILE"),
        home => home,
    };
    Some(PathBuf::from(home?).join(".gearup/session.json"))
}

/// Creates the folder for the session file.
pub(crate) fn prepare() -> Result<PathBuf> {
    let path = path()?;
    fs::create_dir_all(folder(&path)).map_err(|_| "SESSION_DIRECTORY_FAILED")?;
    Ok(path)
}

fn folder(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Locks a stable sibling inode. The data file itself is replaced by rename. Nothing may be awaited
/// while this is held, so what the holder reads and then writes stays one step.
async fn lock(path: &Path) -> Result<File> {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|_| "SESSION_LOCK_FAILED")?;
    credentials::acquire(&lock, "SESSION_LOCK_FAILED", "SESSION_BUSY").await?;
    Ok(lock)
}

/// Deletes the session file. Succeeds if there is none.
pub(crate) async fn remove() -> Result<()> {
    let path = path()?;
    if missing(&path) {
        return Ok(());
    }
    let _held = lock(&path).await?;
    delete(&path)
}

fn delete(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err("SESSION_REMOVE_FAILED".into()),
        _ => Ok(()),
    }
}

fn replace(path: &Path, content: &impl Serialize) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(folder(path)).map_err(|_| "SESSION_CREATE_FAILED")?;
    serde_json::to_writer(&mut tmp, content).map_err(|_| "SESSION_WRITE_FAILED")?;
    tmp.flush()
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| "SESSION_WRITE_FAILED")?;
    tmp.persist(path).map_err(|_| "SESSION_REPLACE_FAILED")?;
    Ok(())
}

/// All that stays of a session when another sign-in takes its place.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pin {
    /// Belongs to GEARUP_TOKEN and not to the account that signed in.
    token_origin: String,
}

/// The files before and after a sign-in.
pub(crate) struct SignIn {
    pub(crate) previous: Snapshot,
    /// Read before anybody else could sign in, so it always has the login that was just stored.
    pub(crate) current: Snapshot,
}

/// Stores another login through `store`, which holds the lock of the credentials. The role, scope, choices
/// and manifest belong to the previous account, so they go first and never meet the new login. The
/// lock puts every other save before or after both steps. Other session files that share the login
/// are not known here. `Snapshot::session` turns them down.
pub(crate) async fn replace_login(store: impl FnOnce() -> Result<()>) -> Result<SignIn> {
    let path = prepare()?;
    let _held = lock(&path).await?;
    let previous = Snapshot::read()?;
    match previous.saved_origin() {
        Some(token_origin) => replace(&path, &Pin { token_origin })?,
        None => delete(&path)?,
    }
    store()?;
    let current = Snapshot::read()?;
    Ok(SignIn { previous, current })
}

/// The session file and the sign-in at one moment. All requests of an operation use this sign-in,
/// so the scope of one account never goes out with the token of another. A session is only saved
/// while both are still the same, so what one account was told is never saved for another.
pub(crate) struct Snapshot {
    file: SessionFile,
    login: Stored,
}

/// Why there is no snapshot, and the login that was read before the session file failed. Whoever can
/// do something with the login alone uses this one and never reads another.
pub(crate) struct Unread {
    pub(crate) error: Error,
    pub(crate) login: Stored,
}

/// Names the sign-in in `login`. A renewal keeps it, so new tokens alone change nothing here.
fn login_id(login: &Stored) -> Option<&str> {
    Some(&login.as_ref().ok()?.as_ref()?.login_id)
}

/// Whether GEARUP_TOKEN takes the place of the stored login.
fn token_in_environment() -> bool {
    env::var_os("GEARUP_TOKEN").is_some()
}

impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.file == other.file && self.same_login(other)
    }
}

// Lets a test change the files between one read and the next.
#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_READ: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[derive(PartialEq)]
enum SessionFile {
    Missing,
    Bytes(Vec<u8>),
    // Permissions or the size limit can prevent a bounded read. Never trust
    // this file for credentials, but detect replacement during recovery.
    Unreadable {
        len: u64,
        modified: std::time::SystemTime,
        #[cfg(unix)]
        identity: (u64, u64, i64, i64),
    },
}

impl Snapshot {
    pub(crate) fn read() -> Result<Self> {
        Self::read_or_login().map_err(|unread| unread.error)
    }

    /// Like `read`, and keeps the login if only the session file cannot be read.
    pub(crate) fn read_or_login() -> std::result::Result<Self, Box<Unread>> {
        let snapshot = Self::read_from(SessionFile::read, Credentials::load);
        #[cfg(test)]
        AFTER_READ.with_borrow_mut(|after| {
            if let Some(after) = after {
                after();
            }
        });
        snapshot
    }

    /// The stored login, or why it cannot be used.
    pub(crate) fn login(&self) -> &Stored {
        &self.login
    }

    /// Another sign-in replaces both files one after the other. If it did so between these reads,
    /// they belong to different accounts and are repeated.
    fn read_from(
        file: impl Fn() -> Result<SessionFile>,
        mut login: impl FnMut() -> Stored,
    ) -> std::result::Result<Self, Box<Unread>> {
        let mut before = login();
        loop {
            let file = match file() {
                Ok(file) => file,
                Err(error) => {
                    return Err(Box::new(Unread {
                        error,
                        login: before,
                    }));
                }
            };
            let after = login();
            if login_id(&before) == login_id(&after) {
                return Ok(Self { file, login: after });
            }
            before = after;
        }
    }

    /// Connects to `server` with the sign-in of this snapshot.
    pub(crate) fn gateway(&self, server: &str) -> Result<Gateway> {
        Gateway::new(server, self.saved_origin().as_deref(), &self.login)
    }

    /// The server of the stored login. GEARUP_TOKEN replaces the login, so then there is none.
    pub(crate) fn login_server(&self) -> Result<Option<String>> {
        if token_in_environment() {
            return Ok(None);
        }
        let login = self.login.as_ref().map_err(|reason| *reason)?;
        Ok(login.as_ref().map(|login| login.server.clone()))
    }

    fn pin(&self) -> Option<Pin> {
        match &self.file {
            SessionFile::Bytes(bytes) => serde_json::from_slice(bytes).ok(),
            _ => None,
        }
    }

    /// Whether nothing is synced for this login. A file that is damaged does not count as nothing.
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.session(None), Ok(None))
    }

    /// Whether both snapshots have the same sign-in. New tokens do not make it another one.
    pub(crate) fn same_login(&self, other: &Self) -> bool {
        login_id(&self.login) == login_id(&other.login)
    }

    /// The session to work with. One that was synced with another sign-in counts as none, because
    /// its scope, choices and manifest belong to that account.
    pub(crate) fn session(&self, role: Option<Role>) -> Result<Option<Session>> {
        let Some(session) = self.any_session()? else {
            return Ok(None);
        };
        let token = token_in_environment();
        if !token {
            self.login.as_ref().map_err(|reason| *reason)?;
        }
        let without_login = token && session.login_id.is_none();
        if !without_login && session.login_id.as_deref() != login_id(&self.login) {
            return Ok(None);
        }
        if role.is_some_and(|r| r != session.role) {
            return Err("CROSS_ROLE_FORBIDDEN".into());
        }
        Ok(Some(session))
    }

    /// The session in the file, whichever sign-in it belongs to. Only the pin of GEARUP_TOKEN and
    /// the access cap may be taken from it directly.
    pub(crate) fn any_session(&self) -> Result<Option<Session>> {
        if self.file == SessionFile::Missing || self.pin().is_some() {
            return Ok(None);
        }
        let SessionFile::Bytes(bytes) = &self.file else {
            return Err("SESSION_UNAVAILABLE".into());
        };
        let mut session: Session = serde_json::from_slice(bytes).map_err(|_| "INVALID_SESSION")?;
        session.manifest.check(session.role)?;
        session.scope.cookie(session.role)?;
        crate::remote_bridge::server_url(&session.server)?;
        session.recover_cap();
        Ok(Some(session))
    }

    /// The saved session, if it is usable and belongs to this server and role.
    pub(crate) fn saved_for(&self, server: &str, role: Role) -> Option<Session> {
        let session = self.session(None).ok().flatten()?;
        (session.server == server && session.role == role).then_some(session)
    }

    /// The scope whose access cap still holds on its company, even after another sign-in. A cap only
    /// narrows, so `Scope::settle_cap` may compare it, but nothing else may use this scope.
    pub(crate) fn capped_scope(&self, server: &str, role: Role) -> Option<Scope> {
        let session = self.any_session().ok().flatten()?;
        (session.server == server && session.role == role).then_some(session.scope)
    }

    /// The origin that GEARUP_TOKEN is pinned to. It belongs to no sign-in, so it outlasts them.
    pub(crate) fn saved_origin(&self) -> Option<String> {
        match self.pin() {
            Some(pin) => Some(pin.token_origin),
            None => self.any_session().ok().flatten()?.token_origin,
        }
    }
}

impl SessionFile {
    fn read() -> Result<Self> {
        let p = path()?;
        let meta = match fs::metadata(&p) {
            Ok(meta) if meta.is_file() => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::Missing),
            _ => return Err("SESSION_UNAVAILABLE".into()),
        };
        if let Ok(bytes) = read_file(&p, 12 * 1024 * 1024) {
            return Ok(Self::Bytes(bytes));
        }
        Ok(Self::Unreadable {
            len: meta.len(),
            modified: meta.modified().map_err(|_| "SESSION_UNAVAILABLE")?,
            #[cfg(unix)]
            identity: {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
            },
        })
    }
}

impl Session {
    /// Sessions saved before the cap had its own field only show it as an access below the grant.
    fn recover_cap(&mut self) {
        let narrowed = match &self.available_context {
            Some(who) => who.granted_access(self.role, &self.scope) == Some("owner"),
            None => true,
        };
        if self.scope.access_cap.is_none() && narrowed {
            let saved = self.scope.clone();
            self.scope.settle_cap(&saved, None);
        }
    }

    pub(crate) async fn save(&mut self, expected: Option<&Snapshot>) -> Result<()> {
        let path = prepare()?;
        let _held = lock(&path).await?;
        let current = Snapshot::read()?;
        if let Some(expected) = expected {
            if &current != expected {
                return Err("SESSION_CHANGED".into());
            }
        } else {
            // File imports perform no network I/O. Serialize them and inherit
            // only the validated binding and selection current at the time of the write.
            self.token_origin = current.saved_origin();
            let saved = current.saved_for(&self.server, self.role);
            let wanted = self.scope.clone();
            if let Some(saved) = &saved {
                self.scope = wanted.clone().inherit(&saved.scope);
            }
            self.scope.settle_cap(
                &wanted,
                current.capped_scope(&self.server, self.role).as_ref(),
            );
            // The cached grants tell an access the gateway lowered from a cap the user set.
            self.available_context = saved.and_then(|s| s.available_context);
            crate::remote_bridge::pinned_token(&self.server, self.token_origin.as_deref())?;
        }
        // A sign-in with another session file does not wait for this lock. If one comes in now, this
        // names the login before it and is turned down when it is read.
        self.login_id = match token_in_environment() {
            true => None,
            false => login_id(&current.login).map(str::to_owned),
        };
        replace(&path, self)
    }
}

pub fn status(session: Option<&Session>, role: Option<Role>) -> Value {
    let scope = session.map(|s| &s.scope);
    json!({"ok":true,"role":session.map(|s|s.role).or(role),"server":session.map(|s|&s.server),
        "company":scope.and_then(|s|s.company.as_ref()),"supplier":scope.and_then(|s|s.supplier.as_ref()),
        "demandAccess":scope.and_then(|s|s.demand_access.as_ref()),
        "supporterLane":scope.and_then(|s|s.lane.as_ref()),"laneId":scope.and_then(|s|s.lane_id.as_ref()),
        "supplierAccess":scope.and_then(|s|s.supplier_access.as_ref()),
        "delegatedWorkspace":scope.and_then(|s|s.delegated_workspace.as_ref()),
        "manifestSha256":session.map(|s|&s.manifest.sha256),
        "availableContext":session.and_then(|s|s.available_context.as_ref()),
        "localEngines":["gearup-media","gearup-ooxml","gearup-floorplan","gearup-landing-validator"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_session_path_skips_empty_variables_and_knows_windows() {
        let home = |folder: &str| Some(PathBuf::from(folder).join(".gearup/session.json"));
        for (vars, windows, expected) in [
            (
                vec![("GEARUP_SESSION_FILE", "s.json"), ("HOME", "h")],
                false,
                Some("s.json".into()),
            ),
            (
                vec![("GEARUP_SESSION_FILE", ""), ("HOME", "h")],
                false,
                home("h"),
            ),
            (vec![("HOME", "h"), ("USERPROFILE", "u")], true, home("h")),
            (vec![("USERPROFILE", "u")], true, home("u")),
            (
                vec![
                    ("GEARUP_SESSION_FILE", ""),
                    ("HOME", ""),
                    ("USERPROFILE", "u"),
                ],
                true,
                home("u"),
            ),
            (vec![("USERPROFILE", "u")], false, None),
            (vec![("HOME", ""), ("USERPROFILE", "")], true, None),
            (vec![], true, None),
        ] {
            let var = |key: &str| {
                let found = vars.iter().find(|(name, _)| *name == key);
                found.map(|(_, value)| OsString::from(value))
            };
            assert_eq!(locate(var, windows), expected, "{vars:?} {windows}");
        }
    }

    /// A lock that blocks the only thread would end the wait before the other branch ever ran.
    #[tokio::test]
    async fn waiting_for_the_session_lock_leaves_the_runtime_free() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        let held = lock(&path).await.unwrap();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let waiting = lock(&path);
        tokio::pin!(waiting);
        let mut ticks = 0;
        loop {
            tokio::select! {
                lock = &mut waiting => break drop(lock.unwrap()),
                () = tokio::time::sleep(Duration::from_millis(5)) => ticks += 1,
            }
        }
        holder.join().unwrap();
        assert!(ticks > 0);
    }

    /// Part of V421CLI-C1. Another account signs in between the reads of the two files.
    #[test]
    fn a_snapshot_never_joins_two_sign_ins() {
        let login = |id: &str| -> Stored {
            Ok(Some(Credentials {
                login_id: id.into(),
                server: String::new(),
                origin: String::new(),
                token_endpoint: String::new(),
                client_id: String::new(),
                access_token: String::new(),
                refresh_token: None,
                expires_at_epoch_secs: 0,
            }))
        };
        let bytes = |text: &str| SessionFile::Bytes(text.into());
        // The login that each read finds, and the session file that goes with the last one.
        for (logins, files, expected) in [
            (vec!["a", "a"], vec!["a"], ("a", "a")),
            (vec!["a", "b", "b"], vec!["a", "b"], ("b", "b")),
            (vec!["a", "b", "b"], vec!["b", "b"], ("b", "b")),
            (vec!["a", "b", "c", "c"], vec!["a", "b", "c"], ("c", "c")),
        ] {
            let files = std::cell::RefCell::new(files.into_iter());
            let mut logins = logins.into_iter();
            let snapshot = Snapshot::read_from(
                || Ok(bytes(files.borrow_mut().next().unwrap())),
                || login(logins.next().unwrap()),
            )
            .ok()
            .unwrap();
            assert_eq!(login_id(&snapshot.login), Some(expected.0));
            assert!(snapshot.file == bytes(expected.1));
            assert!(logins.next().is_none() && files.borrow_mut().next().is_none());
        }
        // A session file that cannot be read ends it with the login that was read last, and no
        // login is read after that.
        for (logins, files, expected) in [
            (vec!["a"], vec![None], "a"),
            (vec!["a", "b"], vec![Some("a"), None], "b"),
        ] {
            let files = std::cell::RefCell::new(files.into_iter());
            let mut logins = logins.into_iter();
            let unread = Snapshot::read_from(
                || {
                    let file = files.borrow_mut().next().unwrap();
                    Ok(bytes(file.ok_or("SESSION_UNAVAILABLE")?))
                },
                || login(logins.next().expect("no other login is read")),
            )
            .err()
            .unwrap();
            assert_eq!(unread.error.to_string(), "SESSION_UNAVAILABLE");
            assert_eq!(login_id(&unread.login), Some(expected));
            assert!(logins.next().is_none() && files.borrow_mut().next().is_none());
        }
    }
}
