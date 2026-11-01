//! Direct, enrolled Claustrum consumer. Provider credentials are only held in memory.

mod private_files;
#[cfg(test)]
#[path = "../tests/support/claustrum_peer.rs"]
pub(crate) mod test_peer;
#[cfg(test)]
mod tests;
mod wire;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fmt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Error>;

const CONSUMER_NAME: &str = "openusage-cli";
const LLM_CATEGORY: &str = "llm-provider";

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefusalClass {
    Transient,
    Permanent,
    AuthRequired,
    ContextOverflow,
}

/// Known refusal codes are safe to display; unfamiliar codes are redacted without losing their class.
#[derive(Debug)]
pub enum Error {
    Local(&'static str),
    Protocol,
    Timeout,
    Refused {
        code: &'static str,
        class: RefusalClass,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(message) => f.write_str(message),
            Self::Protocol => f.write_str("invalid Claustrum response"),
            Self::Timeout => f.write_str("Claustrum operation timed out"),
            Self::Refused { code, class } => write!(f, "Claustrum refused: {code} ({class:?})"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub credential_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub record_version: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentToken {
    token: String,
    token_generation: u64,
}

pub fn token_path() -> anyhow::Result<PathBuf> {
    Ok(crate::config::config_path()?
        .with_file_name("claustrum")
        .join("enrollment.json"))
}

pub fn connection_candidates() -> anyhow::Result<Vec<PathBuf>> {
    Ok(subc_transport::connection_file::discovery_candidates(
        None,
        std::env::var_os("SUBC_CONNECTION_FILE").as_deref(),
    ))
}

fn parse_token(bytes: &[u8]) -> Result<EnrollmentToken> {
    let token: EnrollmentToken = serde_json::from_slice(bytes).map_err(|_| {
        Error::Local("invalid Claustrum enrollment file; expected token/token_generation JSON")
    })?;
    if !lower_hex_32(&token.token) || !(1..=9_007_199_254_740_991).contains(&token.token_generation)
    {
        return Err(Error::Local(
            "invalid Claustrum enrollment token or generation",
        ));
    }
    Ok(token)
}

fn lower_hex_32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(Error::Protocol);
    }
    Ok(())
}
fn optional_text(value: Option<&str>) -> Result<()> {
    value.map_or(Ok(()), text)
}

#[derive(Deserialize)]
struct Inventory {
    credentials: Vec<InventoryRow>,
    #[serde(rename = "grants")]
    _grants: usize,
    grant_tuples: Vec<GrantTuple>,
    view: String,
}

#[derive(Deserialize)]
struct GrantTuple {
    selector_kind: String,
    selector: String,
    operation: String,
}

#[derive(Deserialize)]
struct InventoryRow {
    id: String,
    #[serde(rename = "type")]
    credential_type: String,
    refresh_adapter: Option<String>,
    provider_ids: Vec<String>,
    operations: Vec<String>,
    email: Option<String>,
    account_id: Option<String>,
    categories: Vec<String>,
    serves: Vec<String>,
    state: String,
    #[serde(rename = "record_version")]
    _record_version: u64,
    org_name: Option<String>,
    plan_tier: Option<String>,
    plan_tier_source: Option<String>,
    auth_method: Option<String>,
}

fn accounts(plugin_id: &str, inventory: &Inventory) -> Result<Vec<Account>> {
    text(&inventory.view)?;
    for grant in &inventory.grant_tuples {
        text(&grant.selector_kind)?;
        text(&grant.selector)?;
        text(&grant.operation)?;
    }
    let mut result = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for row in &inventory.credentials {
        text(&row.id)?;
        text(&row.credential_type)?;
        optional_text(row.refresh_adapter.as_deref())?;
        optional_text(row.email.as_deref())?;
        optional_text(row.account_id.as_deref())?;
        optional_text(row.org_name.as_deref())?;
        optional_text(row.plan_tier.as_deref())?;
        optional_text(row.plan_tier_source.as_deref())?;
        optional_text(row.auth_method.as_deref())?;
        text(&row.state)?;
        for value in row
            .operations
            .iter()
            .chain(&row.provider_ids)
            .chain(&row.categories)
            .chain(&row.serves)
        {
            text(value)?;
        }
        if !ids.insert(&row.id) {
            return Err(Error::Protocol);
        }
        let matches = match plugin_id {
            // Inventory type classifies the ID; auth_method describes the actual record.
            "claude" => {
                row.auth_method.as_deref() == Some("oauth")
                    && row.refresh_adapter.as_deref() == Some("anthropic")
            }
            "codex" => {
                row.auth_method.as_deref() == Some("chatgpt")
                    && row.refresh_adapter.as_deref() == Some("openai")
            }
            "openrouter" => {
                row.refresh_adapter.is_none()
                    && row.auth_method.as_deref() == Some("apikey")
                    && (row.provider_ids.iter().any(|p| p == "openrouter")
                        || row.id == "apikey:openrouter"
                        || row
                            .id
                            .strip_prefix("apikey:openrouter:")
                            .is_some_and(|label| !label.is_empty()))
            }
            _ => false,
        };
        if matches && row.operations.iter().any(|operation| operation == "read") {
            result.push(Account {
                credential_id: row.id.clone(),
                name: format!("Claustrum {}", row.email.as_deref().unwrap_or(&row.id)),
                account_id: row.account_id.clone(),
            });
        }
    }
    Ok(result)
}

pub fn discover(
    plugin_id: &str,
    token_file: &Path,
    connection_files: &[PathBuf],
) -> anyhow::Result<Vec<Account>> {
    let Some(bytes) = private_files::read(token_file)? else {
        return Ok(Vec::new());
    };
    let token = parse_token(&bytes)?;
    wire::run(async {
        let mut client = wire::Client::connect(connection_files).await?;
        let result = client
            .call(
                "credential.list_scoped",
                json!({"enrollment_token":token.token}),
            )
            .await?;
        let inventory: Inventory = serde_json::from_value(result).map_err(|_| Error::Protocol)?;
        let accounts = accounts(plugin_id, &inventory)?;
        if !inventory.grant_tuples.iter().any(|grant| {
            grant.selector_kind == "category"
                && grant.selector == LLM_CATEGORY
                && grant.operation == "read"
        }) {
            log::warn!(
                "Claustrum access is limited: no read grant for category '{LLM_CATEGORY}'; only explicitly authorized credentials are visible. Run '{CONSUMER_NAME} claustrum-enroll' to grant category access."
            );
        }
        Ok(accounts)
    })
}

#[derive(Deserialize)]
struct Served {
    payload: Vec<u8>,
    expires_at_ms: Option<i64>,
    account_id: Option<String>,
    record_version: u64,
    credential_id: String,
}

fn decode_credential(credential_id: &str, result: Value) -> Result<Credential> {
    let served: Served = serde_json::from_value(result).map_err(|_| Error::Protocol)?;
    if served.credential_id != credential_id {
        return Err(Error::Protocol);
    }
    let access_token = String::from_utf8(served.payload).map_err(|_| Error::Protocol)?;
    text(&access_token)?;
    optional_text(served.account_id.as_deref())?;
    Ok(Credential {
        access_token,
        expires_at: served.expires_at_ms,
        account_id: served.account_id,
        record_version: served.record_version,
    })
}

fn require_token(path: &Path) -> Result<EnrollmentToken> {
    parse_token(
        &private_files::read(path)?.ok_or(Error::Local("Claustrum enrollment file is missing"))?,
    )
}

pub fn get(
    credential_id: &str,
    token_file: &Path,
    connection_files: &[PathBuf],
) -> anyhow::Result<Credential> {
    text(credential_id)?;
    let token = require_token(token_file)?;
    wire::run(async {
        let mut client = wire::Client::connect(connection_files).await?;
        let result = client
            .call(
                "credential.get_scoped",
                json!({"credential_id":credential_id,"enrollment_token":token.token}),
            )
            .await?;
        decode_credential(credential_id, result)
    })
}

/// Call only for a provider response that establishes invalid authentication, not a
/// rate limit, missing permission, transport failure or generic forbidden response.
pub fn report_auth_failure(
    credential_id: &str,
    record_version: u64,
    provider_status: u16,
    token_file: &Path,
    connection_files: &[PathBuf],
) -> anyhow::Result<()> {
    if !matches!(provider_status, 401 | 403) {
        return Err(Error::Local(
            "only credential authentication failures (401/403) may be reported",
        )
        .into());
    }
    text(credential_id)?;
    let token = require_token(token_file)?;
    wire::run(async {
        let mut client = wire::Client::connect(connection_files).await?;
        let result = client.call("credential.report_auth_failure", json!({"credential_id":credential_id,"record_version":record_version,"provider_status":provider_status,"enrollment_token":token.token,"reporter_source":"direct"})).await?;
        if result.get("accepted").and_then(Value::as_bool) != Some(true) {
            return Err(Error::Protocol);
        }
        Ok(())
    })
}

fn unwrap_result(value: Value) -> Result<Value> {
    let result = value.get("result").ok_or(Error::Protocol)?;
    if let Some(error) = result.get("error") {
        let code = error
            .get("code")
            .and_then(Value::as_str)
            .ok_or(Error::Protocol)?;
        let code = match code {
            "not_found" => "not_found",
            "needs_reauth" => "needs_reauth",
            "refresh_unsupported" => "refresh_unsupported",
            "refresh_failed" => "refresh_failed",
            "store_error" => "store_error",
            "vault_locked" => "vault_locked",
            "corrupt" => "corrupt",
            "invalid_params" => "invalid_params",
            "pending_exists" => "pending_exists",
            "pending_queue_full" => "pending_queue_full",
            "already_consumed" => "already_consumed",
            "superseded" => "superseded",
            "stale_generation" => "stale_generation",
            "ttl_unsatisfiable" => "ttl_unsatisfiable",
            "kind_not_gettable" => "kind_not_gettable",
            "report_status_not_credential_death" => "report_status_not_credential_death",
            _ => "unrecognized",
        };
        let class = serde_json::from_value(error.get("class").cloned().ok_or(Error::Protocol)?)
            .map_err(|_| Error::Protocol)?;
        return Err(Error::Refused { code, class });
    }
    Ok(result.clone())
}

mod enrollment;
pub use enrollment::enroll;
