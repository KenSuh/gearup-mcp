use crate::{
    Result, field, local_engines, read_file, remote_bridge,
    session::{self, Role, Scope, Session, Snapshot},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, path::Path};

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
            && let Some(error) = remote_bridge::rpc_error(&mut doc)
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

pub async fn sync(server: &str, role: Role, scope: Scope, path: Option<&Path>) -> Result<Value> {
    if let Some(path) = path {
        let server = remote_bridge::server_url(server)?;
        scope.cookie(role)?;
        let bytes = read_file(path, remote_bridge::MANIFEST_LIMIT)?;
        let mut session = Session {
            server,
            role,
            scope,
            token_origin: None,
            manifest: Manifest::parse(&bytes, role, true)?,
        };
        session.save(None)?;
        return Ok(session::status(Some(&session), None));
    }
    let snapshot = Snapshot::read()?;
    sync_session(server, role, scope, &snapshot, snapshot.saved_origin()).await
}

async fn sync_session(
    server: &str,
    role: Role,
    scope: Scope,
    expected: &Snapshot,
    saved_origin: Option<String>,
) -> Result<Value> {
    let server = remote_bridge::server_url(server)?;
    scope.cookie(role)?;
    let (bytes, used_origin) =
        remote_bridge::manifest(&server, role, &scope, saved_origin.as_deref()).await?;
    let mut session = Session {
        server,
        token_origin: used_origin.or(saved_origin),
        role,
        scope,
        manifest: Manifest::parse(&bytes, role, false)?,
    };
    session.save(Some(expected))?;
    Ok(session::status(Some(&session), None))
}

impl Session {
    fn check_scope(&self, action: &Value) -> Result<()> {
        if action["supplierScope"] == "owner_only"
            && self.scope.supplier_access.as_deref() != Some("owner")
        {
            return Err("OWNER_REQUIRED".into());
        }
        let lane = self.scope.lane.as_deref();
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
            if action["localEngineCapability"] == "gearup-landing-validator" {
                return local_engines::validate_landing(input, mcp);
            }
            return Err("UNKNOWN_LOCAL_ENGINE".into());
        }
        let result = remote_bridge::call(self, "gearup.run_action", params).await?;
        let mut scope = self.scope.clone();
        match action["id"].as_str() {
            Some("demand.company.switch") => scope.company = Some(field(&result, "id")?.into()),
            Some("supplier.company.switch") => scope.supplier = Some(field(&result, "id")?.into()),
            Some("supporter.lane.switch") => {
                let (lane, id) = field(&result, "id")?
                    .split_once(':')
                    .ok_or("INVALID_LANE")?;
                scope.lane = Some(lane.into());
                scope.lane_id = Some(id.into());
            }
            _ => return Ok(result),
        }
        sync_session(
            &self.server,
            self.role,
            scope,
            snapshot,
            self.token_origin.clone(),
        )
        .await?;
        Ok(result)
    }
}

pub async fn execute(name: &str, mut args: Value, role: Option<Role>) -> Result<Value> {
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
    if let Some(tool) = local_engines::TOOLS.iter().find(|t| t.name == name) {
        if let Some(path) = args.as_object_mut().and_then(|m| m.remove("input")) {
            let path =
                local_engines::scoped_path(path.as_str().ok_or("INVALID_PATH")?, role.is_some())?;
            local_engines::input_file(tool, &mut args, &path)?;
        }
        return tokio::task::spawn_blocking(move || local_engines::run(tool, args))
            .await
            .map_err(|_| "ENGINE_FAILED")?;
    }
    let snapshot = Snapshot::read()?;
    let session = snapshot.session(role)?;
    if name == "gearup.status" {
        return Ok(session::status(session.as_ref(), role));
    }
    let session = session.ok_or("SYNC_REQUIRED")?;
    match name {
        "gearup.sync" => {
            sync_session(
                &session.server,
                session.role,
                session.scope.clone(),
                &snapshot,
                session.token_origin.clone(),
            )
            .await
        }
        "gearup.watch" => remote_bridge::next_event(&session).await,
        "gearup.discover_actions" => Ok(session.discover(&args)),
        "gearup.run_action" => session.run_action(args, role.is_some(), &snapshot).await,
        "catalog.list_taxonomies" => {
            let kind = field(&args, "kind")?;
            remote_bridge::call(&session, name, json!({"kind":kind})).await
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
            remote_bridge::call(&session, name, args).await
        }
        _ => Err("UNKNOWN_TOOL".into()),
    }
}
