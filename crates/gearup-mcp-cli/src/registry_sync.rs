use crate::{
    Error, Result, failure, field, local_engines, read_file, remote_app,
    remote_bridge::{self, Gateway},
    session::{self, Role, Scope, Session, SignIn, Snapshot, SwitchTarget},
    whoami::WhoAmI,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, env, path::Path};

/// Who runs an operation. MCP callers are confined to GEARUP_FILE_ROOT and may be pinned to a role.
#[derive(Clone, Copy)]
pub enum Caller {
    Cli,
    Mcp { pinned: Option<Role> },
}

impl Caller {
    fn is_mcp(self) -> bool {
        matches!(self, Self::Mcp { .. })
    }

    fn pinned(self) -> Option<Role> {
        match self {
            Self::Cli => None,
            Self::Mcp { pinned } => pinned,
        }
    }
}

#[derive(PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub sha256: String,
    document: Value,
}

fn hash(value: &Value) -> String {
    format!("{:x}", Sha256::digest(value.to_string().as_bytes()))
}

fn approval(action: &Value) -> bool {
    action["mutationRisk"] == "irreversible_approval_required"
}

impl Manifest {
    fn parse(bytes: &[u8], role: Role, from_file: bool) -> Result<Self> {
        let mut doc: Value = serde_json::from_slice(bytes).map_err(|_| "INVALID_MANIFEST")?;
        if !from_file
            && doc["jsonrpc"] == "2.0"
            && let Some(error) = remote_bridge::rpc_error(&mut doc, None)
        {
            return Err(error);
        }
        let digest = doc
            .as_object_mut()
            .ok_or("INVALID_MANIFEST")?
            .shift_remove("manifestSha256");
        let sha256 = hash(&doc);
        match digest {
            Some(v) if v != sha256 => return Err("MANIFEST_SHA256_MISMATCH".into()),
            None if !from_file => return Err("MANIFEST_SHA256_REQUIRED".into()),
            _ => {}
        }
        let manifest = Self {
            sha256,
            document: doc,
        };
        manifest.check(role)?;
        Ok(manifest)
    }

    pub fn check(&self, role: Role) -> Result<()> {
        if self.sha256 != hash(&self.document) {
            return Err("MANIFEST_SHA256_MISMATCH".into());
        }
        if self.document["role"] != role.name() {
            return Err("CROSS_ROLE_FORBIDDEN".into());
        }
        if self.document["byoAgentPhases"]
            != json!(["context_fetch", "agent_local", "validate_save"])
        {
            return Err("INVALID_MANIFEST_PHASES".into());
        }
        let mut seen = HashSet::new();
        for action in self.document["actions"]
            .as_array()
            .ok_or("INVALID_MANIFEST")?
        {
            let id = field(action, "id")?;
            if action["role"] != role.name() || !id.starts_with(&format!("{}.", role.name())) {
                return Err("CROSS_ROLE_FORBIDDEN".into());
            }
            let route = field(action, "apiRoute")?;
            let sensitive = route.starts_with("DELETE ")
                || [id, route].iter().any(|v| {
                    v.split(['.', '_', '/']).any(|word| {
                        matches!(word, "pay" | "payment" | "submit" | "publish" | "delete")
                    })
                });
            if !seen.insert(id)
                || id.split('.').any(|part| {
                    !part.starts_with(|c: char| c.is_ascii_lowercase())
                        || !part
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                || !matches!(
                    field(action, "mutationRisk")?,
                    "read" | "low" | "medium" | "high" | "irreversible_approval_required"
                )
                || (sensitive && !approval(action))
                || !action["companySwitchRequired"].is_boolean()
                || !action["delegatedWorkspaceRequired"].is_boolean()
                || !action
                    .get("editorKind")
                    .is_some_and(|v| v.is_null() || v.is_string())
                || !action.get("interactiveOp").is_some_and(|v| {
                    v.is_null()
                        || (action["editorKind"].is_string()
                            && matches!(v.as_str(), Some("open" | "inspect" | "patch")))
                })
                || (action["binding"] == "local") != (route == "LOCAL_RUST_ENGINE")
                || (action["binding"] == "local" && !action["localEngineCapability"].is_string())
                || !action["inputSchema"].is_object()
                || !action["outputSchema"].is_object()
                || !matches!(
                    field(action, "binding")?,
                    "local" | "gateway_contract" | "next_route"
                )
                || !matches!(
                    field(action, "byoAgentPhase")?,
                    "context_fetch" | "validate_save" | "agent_local" | "deterministic_infra"
                )
                || (role == Role::Demand
                    && !action["demandScope"].is_null()
                    && !matches!(
                        action["demandScope"].as_str(),
                        Some("owner_only" | "owner_or_delegate")
                    ))
                || (role == Role::Supplier
                    && !matches!(
                        field(action, "supplierScope")?,
                        "owner_only" | "owner_or_bound_staff"
                    ))
                || (role == Role::Supporter
                    && !matches!(
                        field(action, "supporterLaneScope")?,
                        "association_head"
                            | "association_member"
                            | "individual_or_business"
                            | "head_or_individual_business"
                            | "any_supporter"
                    ))
            {
                return Err("INVALID_ACTION_DESCRIPTOR".into());
            }
            for key in ["title", "description", "domain"] {
                field(action, key)?;
            }
        }
        Ok(())
    }
}

fn manifest_role(bytes: &[u8]) -> Result<Role> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| "INVALID_MANIFEST")?;
    Role::deserialize(&doc["role"]).map_err(|_| "INVALID_MANIFEST_ROLE".into())
}

/// Without `server`, this syncs with the server of the session or else of the stored login.
pub async fn sync(
    server: Option<&str>,
    role: Option<Role>,
    scope: Scope,
    path: Option<&Path>,
) -> Result<Value> {
    let snapshot = Snapshot::read()?;
    let server = match server {
        Some(server) => server.to_owned(),
        None => {
            default_server(snapshot.session(None)?.as_ref(), &snapshot)?.ok_or("SERVER_REQUIRED")?
        }
    };
    let server = remote_bridge::server_url(&server)?;
    if let Some(path) = path {
        if let Some(role) = role {
            scope.cookie(role)?;
        }
        let bytes = read_file(path, remote_bridge::MANIFEST_LIMIT)?;
        let role = match role {
            Some(role) => role,
            None => manifest_role(&bytes)?,
        };
        scope.cookie(role)?;
        // Saving fills what the caller left out from the session it replaces.
        let mut session = Session {
            server,
            role,
            scope,
            token_origin: None,
            login_id: None,
            manifest: Manifest::parse(&bytes, role, true)?,
            available_context: None,
        };
        session.save(None).await?;
        return Ok(session::status(Some(&session), None));
    }
    let Some(role) = role else {
        let session = connect(&server, None, &scope, None, &snapshot, &snapshot).await?;
        return Ok(session::status(Some(&session), None));
    };
    scope.cookie(role)?;
    let saved = snapshot.saved_for(&server, role);
    let refresh = Refresh {
        role,
        ask_whoami: false,
        wanted: scope,
        context: saved.as_ref().and_then(|s| s.available_context.clone()),
        saved: saved.map(|s| s.scope),
        capped: snapshot.capped_scope(&server, role),
    };
    refresh
        .run(&mut snapshot.gateway(&server)?, &snapshot)
        .await
}

/// Syncs the account of a login that was just stored. Of the previous session only the access cap
/// can return, which never widens anything.
pub(crate) async fn sign_in(server: &str, role: Option<Role>, files: &SignIn) -> Result<Value> {
    let wanted = Scope::default();
    let session = connect(server, role, &wanted, None, &files.current, &files.previous).await?;
    let mut status = session::status(Some(&session), None);
    status["scope"] = json!(session.scope);
    Ok(status)
}

/// Resolves the role and scope through whoami, then caches that role's manifest. The access cap in
/// `capped` holds if the account still has that company. Every request uses the login in `expected`.
async fn connect(
    server: &str,
    role: Option<Role>,
    wanted: &Scope,
    current: Option<&Session>,
    expected: &Snapshot,
    capped: &Snapshot,
) -> Result<Session> {
    let mut gateway = expected.gateway(server)?;
    let server = gateway.server().to_owned();
    let who = remote_bridge::whoami(&mut gateway).await?;
    let role = who.choose_role(role)?;
    let current = current.filter(|s| s.role == role).map(|s| &s.scope);
    let mut scope = who.resolve(role, wanted, current)?;
    scope.settle_cap(wanted, capped.capped_scope(&server, role).as_ref());
    let manifest = fetch_manifest(&mut gateway, role, &scope).await?;
    let mut session = Session {
        server,
        token_origin: gateway.pin().or(expected.saved_origin()),
        login_id: None,
        role,
        scope,
        manifest,
        available_context: Some(who.choices()),
    };
    session.save(Some(expected)).await?;
    Ok(session)
}

async fn fetch_manifest(gateway: &mut Gateway, role: Role, scope: &Scope) -> Result<Manifest> {
    let bytes = remote_bridge::manifest(gateway, role, scope).await?;
    Manifest::parse(&bytes, role, false)
}

/// A sync whose role is already known. The manifest comes first, so gateways without whoami keep
/// working. Whoami then only fills in what the caller left out. If it answers that the scope is not
/// usable or not decided, the sync fails and the session file stays as it was.
struct Refresh {
    role: Role,
    /// What the caller named. An access in here is always the user's own word.
    wanted: Scope,
    /// The scope this sync replaces, if it belongs to the same server and role. It supplies what
    /// `wanted` leaves out, from the first request on.
    saved: Option<Scope>,
    /// The scope whose access cap still holds. It can come from a sign-in before this one.
    capped: Option<Scope>,
    context: Option<WhoAmI>,
    /// Look the scope up even if nothing seems to be missing.
    ask_whoami: bool,
}

impl Refresh {
    /// `gateway` has to come from `expected`, the snapshot that is checked before saving.
    async fn run(self, gateway: &mut Gateway, expected: &Snapshot) -> Result<Value> {
        let mut scope = match &self.saved {
            Some(saved) => self.wanted.clone().inherit(saved),
            None => self.wanted.clone(),
        };
        scope.settle_cap(&self.wanted, self.capped.as_ref());
        scope.cookie(self.role)?;
        let manifest = fetch_manifest(gateway, self.role, &scope).await?;
        let mut session = Session {
            server: gateway.server().to_owned(),
            token_origin: gateway.pin().or(expected.saved_origin()),
            login_id: None,
            role: self.role,
            scope,
            manifest,
            available_context: self.context,
        };
        let mut warning = None;
        if gateway.is_authenticated()
            && (self.ask_whoami
                || session.available_context.is_some()
                || session.scope != self.wanted
                || session.scope_incomplete())
        {
            warning = session
                .complete_scope(
                    gateway,
                    &self.wanted,
                    self.saved.as_ref(),
                    self.capped.as_ref(),
                )
                .await?;
        }
        session.save(Some(expected)).await?;
        let mut status = session::status(Some(&session), None);
        if let Some(warning) = warning {
            status["whoamiWarning"] = json!(warning);
        }
        Ok(status)
    }
}

/// Switches role or scope. Everything not named stays as it is while the account still holds it.
async fn switch(target: SwitchTarget, pinned: Option<Role>, snapshot: &Snapshot) -> Result<Value> {
    if target == SwitchTarget::default() {
        return Err("SWITCH_TARGET_REQUIRED".into());
    }
    if pinned.is_some() && target.role.is_some_and(|role| pinned != Some(role)) {
        return Err("CROSS_ROLE_FORBIDDEN".into());
    }
    if target.lane_id.is_some() && target.lane.is_none() {
        return Err("INVALID_SCOPE".into());
    }
    let session = snapshot.session(pinned)?;
    let role = target.role.or(session.as_ref().map(|s| s.role)).or(pinned);
    let wanted = Scope {
        company: target.company,
        supplier: target.supplier,
        lane: target.lane,
        lane_id: target.lane_id,
        delegated_workspace: target.delegated_workspace,
        ..Scope::default()
    };
    if let Some(role) = role {
        wanted.cookie(role)?;
    }
    let server = known_server(session.as_ref(), snapshot)?;
    let session = connect(&server, role, &wanted, session.as_ref(), snapshot, snapshot).await?;
    Ok(session::status(Some(&session), None))
}

pub async fn switch_context(target: SwitchTarget) -> Result<Value> {
    switch(target, None, &Snapshot::read()?).await
}

/// The server of the session, else GEARUP_SERVER, else the one of the stored login.
pub(crate) fn default_server(
    session: Option<&Session>,
    snapshot: &Snapshot,
) -> Result<Option<String>> {
    if let Some(session) = session {
        return Ok(Some(session.server.clone()));
    }
    match env::var("GEARUP_SERVER") {
        Ok(server) => Ok(Some(server)),
        Err(_) => snapshot.login_server(),
    }
}

fn known_server(session: Option<&Session>, snapshot: &Snapshot) -> Result<String> {
    default_server(session, snapshot)?.ok_or_else(|| "SYNC_REQUIRED".into())
}

/// Whether whoami gave no answer at all: the gateway was not reached or has no such route.
fn whoami_unavailable(reason: &str) -> bool {
    matches!(reason, "NETWORK_ERROR" | "HTTP_404")
}

/// Lists the account's roles and scopes. Falls back to the list cached with the session when the
/// gateway cannot be reached or has no whoami route.
async fn describe_account(
    server: &str,
    session: Option<&Session>,
    snapshot: &Snapshot,
) -> Result<Value> {
    let mut gateway = snapshot.gateway(server)?;
    let server = gateway.server().to_owned();
    let session = session.filter(|s| s.server == server);
    let cached = session.and_then(|s| s.available_context.as_ref());
    let (mut value, source, warning) = match remote_bridge::whoami(&mut gateway).await {
        Ok(who) => (json!(who), "gateway", None),
        Err(Error::Local(reason)) if whoami_unavailable(&reason) => match cached {
            Some(who) => (json!(who), "session", Some(reason)),
            None => return Err(Error::Local(reason)),
        },
        Err(error) => return Err(error),
    };
    value["ok"] = json!(true);
    value["source"] = json!(source);
    value["server"] = json!(server);
    value["active"] = json!(session.map(|s| json!({"role":s.role,"scope":s.scope})));
    if let Some(warning) = warning {
        value["whoamiWarning"] = json!(warning);
    }
    Ok(value)
}

pub async fn whoami(server: Option<&str>) -> Result<Value> {
    let snapshot = Snapshot::read()?;
    match server {
        // Like a sync, an explicit server works without a usable session file.
        Some(server) => {
            let session = snapshot.session(None).ok().flatten();
            describe_account(server, session.as_ref(), &snapshot).await
        }
        None => whoami_for_session(None, &snapshot).await,
    }
}

async fn whoami_for_session(pinned: Option<Role>, snapshot: &Snapshot) -> Result<Value> {
    let session = snapshot.session(pinned)?;
    let server = known_server(session.as_ref(), snapshot)?;
    describe_account(&server, session.as_ref(), snapshot).await
}

/// First use of an MCP server without `--role`, or of `gearup remote`: signs in from the
/// environment or with the stored login. Returns the files with the new session. The operation
/// belongs to the login in `snapshot`, so it ends if another sign-in has taken its place by then.
async fn bootstrap(snapshot: &Snapshot) -> Result<Snapshot> {
    let server = known_server(None, snapshot)?;
    if !snapshot.gateway(&server)?.is_authenticated() {
        return Err("SYNC_REQUIRED".into());
    }
    match connect(&server, None, &Scope::default(), None, snapshot, snapshot).await {
        // A concurrent request or process created the session first. Use that one.
        Err(Error::Local(reason)) if reason == "SESSION_CHANGED" => {}
        result => drop(result?),
    }
    let synced = Snapshot::read()?;
    if !synced.same_login(snapshot) {
        return Err("LOGIN_CHANGED".into());
    }
    Ok(synced)
}

impl Session {
    /// Whether whoami could tell this session something its scope does not say yet.
    fn scope_incomplete(&self) -> bool {
        let scope = &self.scope;
        // An empty manifest has nothing that a scope could unlock.
        self.actions().next().is_some()
            && match self.role {
                Role::Demand => scope.company.is_none() || scope.demand_access.is_none(),
                Role::Supplier => scope.supplier.is_none() || scope.supplier_access.is_none(),
                Role::Supporter => scope.lane_id.is_none(),
                Role::Admin => false,
            }
    }

    /// Fills what `wanted` leaves out from whoami, preferring the `kept` selection while it is
    /// still granted. The access cap in `capped` holds if its company is selected again. Returns a
    /// warning and changes nothing if whoami is unavailable.
    async fn complete_scope(
        &mut self,
        gateway: &mut Gateway,
        wanted: &Scope,
        kept: Option<&Scope>,
        capped: Option<&Scope>,
    ) -> Result<Option<String>> {
        let who = match remote_bridge::whoami(gateway).await {
            Ok(who) => who,
            Err(Error::Local(reason)) if whoami_unavailable(&reason) => return Ok(Some(reason)),
            Err(error) => return Err(error),
        };
        let role = who.choose_role(Some(self.role))?;
        let mut scope = who.resolve(role, wanted, kept)?;
        scope.settle_cap(wanted, capped);
        self.available_context = Some(who.choices());
        // The gateway lists actions per scope, so a newly selected scope needs its own manifest.
        if scope.cookie(self.role)? != self.scope.cookie(self.role)?
            || scope.delegated_workspace != self.scope.delegated_workspace
        {
            self.manifest = fetch_manifest(gateway, self.role, &scope).await?;
        }
        self.scope = scope;
        Ok(None)
    }

    fn check_scope(&self, action: &Value) -> Result<()> {
        // Sessions saved before demand access existed do not know it. The gateway still enforces it.
        if action["demandScope"] == "owner_only"
            && self.scope.demand_access.as_deref() == Some("delegate")
        {
            return Err("OWNER_REQUIRED".into());
        }
        if action["supplierScope"] == "owner_only"
            && self.scope.supplier_access.as_deref() != Some("owner")
        {
            return Err("OWNER_REQUIRED".into());
        }
        let lane = self.scope.lane.as_deref();
        // `pending_enrollment` is never a required lane, so it only passes the first arm.
        let allowed = match action["supporterLaneScope"].as_str() {
            None | Some("any_supporter") => true,
            Some("head_or_individual_business") => {
                matches!(lane, Some("association_head" | "individual_or_business"))
            }
            Some(required) => lane == Some(required),
        };
        if !allowed {
            return Err("SUPPORTER_LANE_REQUIRED".into());
        }
        if action["delegatedWorkspaceRequired"] == true && self.scope.delegated_workspace.is_none()
        {
            return Err("DELEGATED_WORKSPACE_REQUIRED".into());
        }
        Ok(())
    }

    fn actions(&self) -> impl Iterator<Item = &Value> {
        self.manifest.document["actions"]
            .as_array()
            .into_iter()
            .flatten()
    }

    fn discover(&self, args: &Value) -> Value {
        let query = args["query"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let actions: Vec<_> = self
            .actions()
            .filter(|a| self.check_scope(a).is_ok())
            .filter(|a| {
                ["domain", "editorKind"]
                    .iter()
                    .all(|k| args[k].is_null() || args[k] == a[k])
                    && ["id", "title", "description"].iter().any(|k| {
                        a[k].as_str()
                            .is_some_and(|s| s.to_lowercase().contains(&query))
                    })
            })
            .collect();
        json!({"ok":true,"actions":actions})
    }

    fn find(&self, id: &str) -> Result<&Value> {
        let prefix = id.split('.').next().unwrap_or_default();
        if matches!(prefix, "demand" | "supplier" | "supporter" | "admin")
            && prefix != self.role.name()
        {
            return Err("CROSS_ROLE_FORBIDDEN".into());
        }
        let qualified = if prefix == self.role.name() {
            id.to_owned()
        } else {
            format!("{}.{id}", self.role.name())
        };
        let action = self
            .actions()
            .find(|a| a["id"] == qualified)
            .ok_or("UNKNOWN_ACTION")?;
        self.check_scope(action)?;
        Ok(action)
    }

    /// What the gateway says about this role's GearUp Remote installer. A manifest cached before
    /// that action existed does not list it, so the plain route answers instead.
    async fn remote_download_info(
        &self,
        gateway: &mut Gateway,
        mcp: bool,
        snapshot: &Snapshot,
    ) -> Result<Value> {
        let id = "remote.download_info";
        match self.find(id) {
            Ok(_) => {
                let args = json!({"actionId":id,"input":{}});
                self.run_action(args, mcp, snapshot).await
            }
            Err(Error::Local(reason)) if reason == "UNKNOWN_ACTION" => {
                remote_bridge::remote_download_info(gateway, self).await
            }
            Err(error) => Err(error),
        }
    }

    async fn run_action(&self, args: Value, mcp: bool, snapshot: &Snapshot) -> Result<Value> {
        let id = field(&args, "actionId")?;
        let action = self.find(id)?;
        let input = &args["input"];
        if !input.is_object() {
            return Err("INVALID_ACTION_INPUT".into());
        }
        let mut params = json!({"actionId":action["id"],"input":input});
        if approval(action) {
            let token = field(&args, "confirmToken").map_err(|_| "APPROVAL_REQUIRED")?;
            if args["userApproved"] != true {
                return Err("APPROVAL_REQUIRED".into());
            }
            params["confirmToken"] = json!(token);
            params["userApproved"] = json!(true);
        }
        if action["binding"] == "local" {
            let engine = match action["localEngineCapability"].as_str() {
                Some("gearup-landing-validator") => local_engines::validate_landing,
                Some("gearup-floorplan") => local_engines::vectorize_floorplan,
                _ => return Err("UNKNOWN_LOCAL_ENGINE".into()),
            };
            let input = input.clone();
            return tokio::task::spawn_blocking(move || engine(&input, mcp))
                .await
                .map_err(|_| "ENGINE_FAILED")?;
        }
        let mut gateway = snapshot.gateway(&self.server)?;
        let result = remote_bridge::call(&mut gateway, self, "gearup.run_action", params).await?;
        let mut scope = self.scope.clone();
        match action["id"].as_str() {
            // The old access and its cap belong to the old company, so they never carry over.
            Some("demand.company.switch") => {
                let id = field(&result, "id")?;
                if scope.company.as_deref() != Some(id) {
                    scope = scope.without_access();
                }
                scope.company = Some(id.into());
            }
            Some("supplier.company.switch") => {
                let id = field(&result, "id")?;
                if scope.supplier.as_deref() != Some(id) {
                    scope = scope.without_access();
                }
                scope.supplier = Some(id.into());
            }
            Some("supporter.lane.switch") => {
                let (lane, id) = field(&result, "id")?
                    .split_once(':')
                    .ok_or("INVALID_LANE")?;
                scope.lane = Some(lane.into());
                scope.lane_id = Some(id.into());
            }
            _ => return Ok(result),
        }
        // Until whoami answers, use what is already known about the new company.
        if scope.access().is_none()
            && let Some(access) = self
                .available_context
                .as_ref()
                .and_then(|who| who.granted_access(self.role, &scope))
        {
            match self.role {
                Role::Demand => scope.demand_access = Some(access.into()),
                _ => scope.supplier_access = Some(access.into()),
            }
        }
        let refresh = Refresh {
            role: self.role,
            wanted: scope.without_access(),
            capped: Some(scope.clone()),
            saved: Some(scope),
            context: self.available_context.clone(),
            ask_whoami: true,
        };
        refresh.run(&mut gateway, snapshot).await?;
        Ok(result)
    }
}

/// The input schema of an action in the session of `snapshot`.
pub(crate) fn input_schema(snapshot: &Snapshot, id: &str) -> Result<Value> {
    let session = snapshot.session(None)?.ok_or("SYNC_REQUIRED")?;
    Ok(session.find(id)?["inputSchema"].clone())
}

/// Forwards an MCP request that is not about a tool to the gateway of the current session. It signs
/// in on first use under the same rule as a tool call.
pub(crate) async fn forward(method: &str, params: Value, pinned: Option<Role>) -> Result<Value> {
    let mut snapshot = Snapshot::read()?;
    if pinned.is_none() && snapshot.is_empty() {
        snapshot = bootstrap(&snapshot).await?;
    }
    let session = snapshot.session(pinned)?.ok_or("SYNC_REQUIRED")?;
    let mut gateway = snapshot.gateway(&session.server)?;
    remote_bridge::rpc(&mut gateway, &session, method, params).await
}

/// Gives the arguments their usual names. Doing it twice changes nothing.
fn rename_aliases(args: &mut Value) -> Result<()> {
    if let Some(map) = args.as_object_mut() {
        for (alias, key) in [
            ("user_approved", "userApproved"),
            ("confirm_token", "confirmToken"),
            ("action_id", "actionId"),
            ("base_revision", "baseRevision"),
        ] {
            if let Some(v) = map.remove(alias)
                && map.insert(key.into(), v).is_some()
            {
                return Err("DUPLICATE_ARGUMENT".into());
            }
        }
    }
    Ok(())
}

pub async fn execute(name: &str, mut args: Value, caller: Caller) -> Result<Value> {
    rename_aliases(&mut args)?;
    if let Some(tool) = local_engines::TOOLS.iter().find(|t| t.name == name) {
        if let Some(path) = args.as_object_mut().and_then(|m| m.remove("input")) {
            let path = path.as_str().ok_or("INVALID_PATH")?;
            let file = local_engines::open_input(path, caller.is_mcp())?;
            local_engines::input_file(tool, &mut args, file)?;
        }
        return tokio::task::spawn_blocking(move || local_engines::run(tool, args))
            .await
            .map_err(|_| "ENGINE_FAILED")?;
    }
    execute_with(name, args, caller, Snapshot::read()?).await
}

/// Runs an operation with the session and sign-in in `snapshot`. A command that needs them for
/// something else as well passes the one it read, so both halves are about the same account.
pub(crate) async fn execute_with(
    name: &str,
    mut args: Value,
    caller: Caller,
    mut snapshot: Snapshot,
) -> Result<Value> {
    rename_aliases(&mut args)?;
    let pinned = caller.pinned();
    match name {
        "gearup.whoami" => return whoami_for_session(pinned, &snapshot).await,
        "gearup.switch_context" => {
            let target = serde_json::from_value(args).map_err(|_| "INVALID_SWITCH_TARGET")?;
            return switch(target, pinned, &snapshot).await;
        }
        _ => {}
    }
    let remote = remote_app::Operation::parse(name, &args, caller.is_mcp())?;
    let signs_in = match caller {
        Caller::Cli => remote.is_some(),
        Caller::Mcp { pinned } => pinned.is_none(),
    };
    let mut sign_in_error = None;
    if signs_in && snapshot.is_empty() {
        match bootstrap(&snapshot).await {
            Ok(synced) => snapshot = synced,
            Err(error) if name == "gearup.status" => sign_in_error = Some(failure(error)),
            Err(error) => return Err(error),
        }
    }
    let session = snapshot.session(pinned)?;
    if name == "gearup.status" {
        let mut status = session::status(session.as_ref(), pinned);
        if let Some(error) = sign_in_error {
            status["syncError"] = error;
        }
        return Ok(status);
    }
    let session = session.ok_or("SYNC_REQUIRED")?;
    if let Some(operation) = remote {
        let mcp = caller.is_mcp();
        let mut gateway = snapshot.gateway(&session.server)?;
        let info = session
            .remote_download_info(&mut gateway, mcp, &snapshot)
            .await?;
        return operation.run(&mut gateway, &session, info, mcp).await;
    }
    match name {
        "gearup.sync" => {
            let refresh = Refresh {
                role: session.role,
                wanted: session.scope.without_access(),
                saved: Some(session.scope.clone()),
                capped: Some(session.scope.clone()),
                context: session.available_context.clone(),
                ask_whoami: false,
            };
            refresh
                .run(&mut snapshot.gateway(&session.server)?, &snapshot)
                .await
        }
        "gearup.watch" => {
            remote_bridge::next_event(&mut snapshot.gateway(&session.server)?, &session).await
        }
        "gearup.discover_actions" => Ok(session.discover(&args)),
        "gearup.run_action" => session.run_action(args, caller.is_mcp(), &snapshot).await,
        "catalog.list_taxonomies" => {
            let kind = field(&args, "kind")?;
            let mut gateway = snapshot.gateway(&session.server)?;
            remote_bridge::call(&mut gateway, &session, name, json!({"kind":kind})).await
        }
        "editor.open" | "editor.inspect" | "editor.patch" => {
            let kind = field(&args, "editorKind")?;
            let op = &name["editor.".len()..];
            let action = session.find(&format!("editor.{kind}.{op}"))?;
            if action["editorKind"] != kind || action["interactiveOp"] != op || approval(action) {
                return Err("INVALID_EDITOR_ACTION".into());
            }
            field(&args, "resourceId")?;
            if op == "patch" {
                if args["baseRevision"].is_null() && args["etag"].is_null() {
                    return Err("REVISION_REQUIRED".into());
                }
                if args.get("baseRevision").is_some() && args.get("etag").is_some() {
                    return Err("AMBIGUOUS_REVISION".into());
                }
                if args["changes"].as_array().is_none_or(Vec::is_empty) {
                    return Err("CHANGES_REQUIRED".into());
                }
            }
            let mut gateway = snapshot.gateway(&session.server)?;
            remote_bridge::call(&mut gateway, &session, name, args).await
        }
        _ => Err("UNKNOWN_TOOL".into()),
    }
}
