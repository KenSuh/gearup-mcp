use crate::{Result, credentials::missing, read_file, registry_sync::Manifest, whoami::WhoAmI};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env,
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
    pub role: Role,
    pub scope: Scope,
    pub manifest: Manifest,
    /// Roles and scopes the account could switch to when the gateway last listed them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_context: Option<WhoAmI>,
}

pub(crate) fn path() -> Result<PathBuf> {
    env::var_os("GEARUP_SESSION_FILE")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".gearup/session.json")))
        .ok_or("SESSION_PATH_REQUIRED".into())
}

/// Locks a stable sibling inode. The data file itself is replaced by rename.
fn lock(path: &Path) -> Result<File> {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|_| "SESSION_LOCK_FAILED")?;
    lock.lock().map_err(|_| "SESSION_LOCK_FAILED")?;
    Ok(lock)
}

/// Deletes the session file. Succeeds if there is none.
pub(crate) fn remove() -> Result<()> {
    let path = path()?;
    if missing(&path) {
        return Ok(());
    }
    let _held = lock(&path)?;
    match fs::remove_file(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err("SESSION_REMOVE_FAILED".into()),
        _ => Ok(()),
    }
}

#[derive(PartialEq)]
pub(crate) enum Snapshot {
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

    pub(crate) fn session(&self, role: Option<Role>) -> Result<Option<Session>> {
        let bytes = match self {
            Self::Missing => return Ok(None),
            Self::Unreadable { .. } => return Err("SESSION_UNAVAILABLE".into()),
            Self::Bytes(bytes) => bytes,
        };
        let mut session: Session = serde_json::from_slice(bytes).map_err(|_| "INVALID_SESSION")?;
        if role.is_some_and(|r| r != session.role) {
            return Err("CROSS_ROLE_FORBIDDEN".into());
        }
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

    pub(crate) fn saved_origin(&self) -> Option<String> {
        self.session(None).ok().flatten()?.token_origin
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

    pub fn load(role: Option<Role>) -> Result<Option<Self>> {
        Snapshot::read()?.session(role)
    }

    pub(crate) fn save(&mut self, expected: Option<&Snapshot>) -> Result<()> {
        let path = path()?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        fs::create_dir_all(dir).map_err(|_| "SESSION_DIRECTORY_FAILED")?;
        let _held = lock(&path)?;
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
            self.scope
                .settle_cap(&wanted, saved.as_ref().map(|s| &s.scope));
            // The cached grants tell an access the gateway lowered from a cap the user set.
            self.available_context = saved.and_then(|s| s.available_context);
            crate::remote_bridge::pinned_token(&self.server, self.token_origin.as_deref())?;
        }
        let mut tmp = NamedTempFile::new_in(dir).map_err(|_| "SESSION_CREATE_FAILED")?;
        serde_json::to_writer(&mut tmp, self).map_err(|_| "SESSION_WRITE_FAILED")?;
        tmp.flush()
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| "SESSION_WRITE_FAILED")?;
        tmp.persist(path).map_err(|_| "SESSION_REPLACE_FAILED")?;
        Ok(())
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
