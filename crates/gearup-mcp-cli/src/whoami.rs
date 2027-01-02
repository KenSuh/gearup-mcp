//! 서버 whoami 응답의 역할·회사·레인 선택지를 해석해 활성 역할과 스코프를 고른다.
use crate::{
    Error, Result,
    session::{Role, Scope},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DemandAccess {
    Owner,
    Delegate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SupplierAccess {
    Owner,
    Staff,
}

impl DemandAccess {
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Delegate => "delegate",
        }
    }
}

impl SupplierAccess {
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Staff => "staff",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Company {
    tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    company_name: Option<String>,
    access: DemandAccess,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Supplier {
    supplier_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    company_name: Option<String>,
    access: SupplierAccess,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lane {
    /// The gateway's scope value, `<lane>:<lane id>`.
    id: String,
    lane: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    association_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    business_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workspace {
    workspace_id: String,
    #[serde(default)]
    supplier_codes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "role",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum RoleEntry {
    Admin {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mfa_verified: Option<bool>,
    },
    Demand {
        #[serde(default)]
        scope_selection_required: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_scope_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_access: Option<DemandAccess>,
        #[serde(default)]
        companies: Vec<Company>,
    },
    Supplier {
        #[serde(default)]
        scope_selection_required: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_scope_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_access: Option<SupplierAccess>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contract_signed: Option<bool>,
        #[serde(default)]
        suppliers: Vec<Supplier>,
    },
    Supporter {
        #[serde(default)]
        scope_selection_required: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        console_role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_scope_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_lane: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_lane_id: Option<String>,
        #[serde(default)]
        lanes: Vec<Lane>,
        #[serde(default)]
        delegated_workspaces: Vec<Workspace>,
    },
}

impl RoleEntry {
    fn role(&self) -> Role {
        match self {
            Self::Admin { .. } => Role::Admin,
            Self::Demand { .. } => Role::Demand,
            Self::Supplier { .. } => Role::Supplier,
            Self::Supporter { .. } => Role::Supporter,
        }
    }

    /// Drops the fields that only hold at the moment of the lookup, and the admin email.
    fn choices(mut self) -> Self {
        match &mut self {
            Self::Admin { email, .. } => *email = None,
            Self::Demand {
                active_scope_id,
                active_access,
                ..
            } => {
                *active_scope_id = None;
                *active_access = None;
            }
            Self::Supplier {
                active_scope_id,
                active_access,
                ..
            } => {
                *active_scope_id = None;
                *active_access = None;
            }
            Self::Supporter {
                active_scope_id,
                active_lane,
                active_lane_id,
                ..
            } => {
                *active_scope_id = None;
                *active_lane = None;
                *active_lane_id = None;
            }
        }
        self
    }
}

/// The signed-in account's roles. The account subject is never kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoAmI {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kcp_verified: Option<bool>,
    #[serde(default)]
    default_role: Option<Role>,
    #[serde(default)]
    role_selection_required: bool,
    roles: Vec<RoleEntry>,
}

/// Explicit choice, then the current one while it is still granted, then the gateway's, then the only one.
fn pick<'a>(
    ids: &[&'a str],
    explicit: Option<&'a str>,
    current: Option<&'a str>,
    active: Option<&'a str>,
) -> std::result::Result<Option<&'a str>, &'static str> {
    let granted = |id: &&str| ids.contains(id) || active == Some(*id);
    if let Some(id) = explicit {
        return if granted(&id) {
            Ok(Some(id))
        } else {
            Err("SCOPE_NOT_AUTHORIZED")
        };
    }
    if let Some(id) = current.filter(granted).or(active) {
        return Ok(Some(id));
    }
    match ids {
        [] => Ok(None),
        [only] => Ok(Some(only)),
        _ => Err("SCOPE_SELECTION_REQUIRED"),
    }
}

/// An owner may keep a narrower access they asked for. Nobody gets more than the gateway grants.
fn access(granted: Option<&str>, wanted: Option<&str>) -> Option<String> {
    match granted {
        None | Some("owner") => wanted.or(granted),
        lower => lower,
    }
    .map(str::to_owned)
}

fn lane_scope(scope: &Scope) -> Option<String> {
    Some(format!(
        "{}:{}",
        scope.lane.as_ref()?,
        scope.lane_id.as_ref()?
    ))
}

/// The `<lane>:<lane id>` of an active scope ID, which can end in `:<workspace id>`.
fn lane_of(scope_id: &str) -> &str {
    match scope_id.match_indices(':').nth(1) {
        Some((end, _)) => &scope_id[..end],
        None => scope_id,
    }
}

impl WhoAmI {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut doc: Value = serde_json::from_slice(bytes).map_err(|_| "INVALID_WHOAMI")?;
        // A role added on the gateway later must not lock this version out of the known ones.
        let known = |role: &Value| Role::deserialize(role).is_ok();
        doc.get_mut("roles")
            .and_then(Value::as_array_mut)
            .ok_or("INVALID_WHOAMI")?
            .retain(|entry| known(&entry["role"]));
        if !known(&doc["defaultRole"]) {
            doc["defaultRole"] = Value::Null;
        }
        serde_json::from_value(doc).map_err(|_| "INVALID_WHOAMI".into())
    }

    /// The selectable roles and scopes, safe to keep in the session file.
    pub fn choices(self) -> Self {
        Self {
            roles: self.roles.into_iter().map(RoleEntry::choices).collect(),
            ..self
        }
    }

    /// The roles that the account holds.
    pub(crate) fn roles(&self) -> impl Iterator<Item = Role> {
        self.roles.iter().map(RoleEntry::role)
    }

    /// Whether the identity of the account is verified. None if the gateway does not say.
    pub(crate) fn kcp_verified(&self) -> Option<bool> {
        self.kcp_verified
    }

    fn entry(&self, role: Role) -> Option<&RoleEntry> {
        self.roles.iter().find(|entry| entry.role() == role)
    }

    fn choice(&self, reason: &'static str, role: Option<Role>) -> Error {
        Error::Choice {
            reason,
            roles: self
                .roles
                .iter()
                .filter(|entry| role.is_none_or(|role| role == entry.role()))
                .cloned()
                .map(RoleEntry::choices)
                .collect(),
        }
    }

    pub fn choose_role(&self, requested: Option<Role>) -> Result<Role> {
        if self.roles.is_empty() {
            return Err("NO_AUTHORIZED_ROLE".into());
        }
        if let Some(role) = requested {
            return match self.entry(role) {
                Some(_) => Ok(role),
                None => Err(self.choice("ROLE_NOT_AUTHORIZED", None)),
            };
        }
        if let Some(role) = self.default_role.filter(|role| self.entry(*role).is_some()) {
            return Ok(role);
        }
        match self.roles.as_slice() {
            [only] => Ok(only.role()),
            _ => Err(self.choice("ROLE_SELECTION_REQUIRED", None)),
        }
    }

    /// Fills the scope for `role`. `current` is preferred over the gateway's active scope.
    pub fn resolve(&self, role: Role, wanted: &Scope, current: Option<&Scope>) -> Result<Scope> {
        wanted.cookie(role)?;
        let entry = self
            .entry(role)
            .ok_or_else(|| self.choice("ROLE_NOT_AUTHORIZED", None))?;
        let fail = |reason| self.choice(reason, Some(role));
        let mut scope = Scope::default();
        match entry {
            RoleEntry::Admin { .. } => {}
            RoleEntry::Demand {
                active_scope_id,
                companies,
                ..
            } => {
                let ids: Vec<_> = companies.iter().map(|c| c.tenant_id.as_str()).collect();
                scope.company = pick(
                    &ids,
                    wanted.company.as_deref(),
                    current.and_then(|s| s.company.as_deref()),
                    active_scope_id.as_deref(),
                )
                .map_err(fail)?
                .map(str::to_owned);
                scope.demand_access = access(
                    self.granted_access(role, &scope),
                    wanted.demand_access.as_deref(),
                );
            }
            RoleEntry::Supplier {
                active_scope_id,
                suppliers,
                ..
            } => {
                let ids: Vec<_> = suppliers.iter().map(|s| s.supplier_code.as_str()).collect();
                scope.supplier = pick(
                    &ids,
                    wanted.supplier.as_deref(),
                    current.and_then(|s| s.supplier.as_deref()),
                    active_scope_id.as_deref(),
                )
                .map_err(fail)?
                .map(str::to_owned);
                scope.supplier_access = access(
                    self.granted_access(role, &scope),
                    wanted.supplier_access.as_deref(),
                );
            }
            RoleEntry::Supporter {
                active_scope_id,
                active_lane,
                active_lane_id,
                lanes,
                delegated_workspaces,
                ..
            } => {
                // An individual has no active lane ID, so the lane then comes from the scope ID.
                let active = match (active_lane, active_lane_id) {
                    (Some(lane), Some(id)) => Some(format!("{lane}:{id}")),
                    _ => active_scope_id.as_deref().map(|id| lane_of(id).to_owned()),
                };
                // `--lane` without an ID narrows the choice to lanes of that kind.
                let kind = wanted.lane.as_deref();
                let matches_kind = |id: &&str| {
                    kind.is_none_or(|kind| id.split_once(':').is_some_and(|(lane, _)| lane == kind))
                };
                let ids: Vec<_> = lanes
                    .iter()
                    .map(|l| l.id.as_str())
                    .filter(matches_kind)
                    .collect();
                let (explicit, kept) = (lane_scope(wanted), current.and_then(lane_scope));
                let picked = pick(
                    &ids,
                    explicit.as_deref(),
                    kept.as_deref().filter(matches_kind),
                    active.as_deref().filter(matches_kind),
                )
                .map_err(fail)?;
                if let Some(id) = picked {
                    let (lane, id) = id.split_once(':').ok_or("INVALID_WHOAMI")?;
                    scope.lane = Some(lane.to_owned());
                    scope.lane_id = Some(id.to_owned());
                } else if kind.is_some() {
                    return Err(fail("SCOPE_NOT_AUTHORIZED"));
                }
                let ids: Vec<_> = delegated_workspaces
                    .iter()
                    .map(|w| w.workspace_id.as_str())
                    .collect();
                scope.delegated_workspace = match pick(
                    &ids,
                    wanted.delegated_workspace.as_deref(),
                    current.and_then(|s| s.delegated_workspace.as_deref()),
                    None,
                ) {
                    // A workspace is optional. Several stay listed in the session for a later switch.
                    Err("SCOPE_SELECTION_REQUIRED") => None,
                    other => other.map_err(fail)?.map(str::to_owned),
                };
            }
        }
        scope.cookie(role)?;
        Ok(scope)
    }

    /// The access the gateway grants on the company or supplier that `scope` selects.
    pub fn granted_access(&self, role: Role, scope: &Scope) -> Option<&'static str> {
        match self.entry(role)? {
            RoleEntry::Demand {
                active_scope_id,
                active_access,
                companies,
                ..
            } => {
                let id = scope.company.as_ref()?;
                companies
                    .iter()
                    .find(|c| c.tenant_id == *id)
                    .map(|c| c.access)
                    .or(active_access.filter(|_| active_scope_id.as_ref() == Some(id)))
                    .map(DemandAccess::name)
            }
            RoleEntry::Supplier {
                active_scope_id,
                active_access,
                suppliers,
                ..
            } => {
                let id = scope.supplier.as_ref()?;
                suppliers
                    .iter()
                    .find(|s| s.supplier_code == *id)
                    .map(|s| s.access)
                    .or(active_access.filter(|_| active_scope_id.as_ref() == Some(id)))
                    .map(SupplierAccess::name)
            }
            RoleEntry::Admin { .. } | RoleEntry::Supporter { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The gateway appends the delegated workspace to the active scope ID, but lists the lane, and
    /// expects it back, without one.
    #[test]
    fn the_active_lane_leaves_out_the_workspace() {
        for (active, lane, lane_id) in [
            (
                "individual_or_business:self:ws-1",
                "individual_or_business",
                "self",
            ),
            (
                "individual_or_business:self",
                "individual_or_business",
                "self",
            ),
            ("association_member:55:ws-1", "association_member", "55"),
        ] {
            // Two lanes, so only the active one can decide.
            let who = json!({"roles":[{"role":"supporter","activeScopeId":active,"activeLane":lane,
                "activeLaneId":null,"delegatedWorkspaces":[{"workspaceId":"ws-1"}],
                "lanes":[{"id":"association_member:55","lane":"association_member"},
                    {"id":"individual_or_business:self","lane":"individual_or_business"}]}]});
            let who = WhoAmI::parse(who.to_string().as_bytes()).unwrap();
            let scope = who
                .resolve(Role::Supporter, &Scope::default(), None)
                .unwrap();
            assert_eq!(scope.lane.as_deref(), Some(lane), "{active}");
            assert_eq!(scope.lane_id.as_deref(), Some(lane_id), "{active}");
            assert_eq!(scope.delegated_workspace.as_deref(), Some("ws-1"));
            let cookie = scope.cookie(Role::Supporter).unwrap().unwrap();
            assert_eq!(cookie, format!("gearup_mcp_lane={lane}:{lane_id}"));
        }
    }
}
