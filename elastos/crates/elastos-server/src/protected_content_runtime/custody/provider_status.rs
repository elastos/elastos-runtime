//! Provider startup status schema and capabilities validation helpers.

use serde_json::Value;

use super::{
    CUSTODY_PROVIDER_ID, CUSTODY_PROVIDER_OPERATIONS, CUSTODY_PROVIDER_REQUEST_SCHEMA_V1,
    CUSTODY_PROVIDER_RESPONSE_SCHEMA_V1, DECRYPT_PROVIDER_REQUEST_SCHEMA_V1,
    DECRYPT_PROVIDER_RESPONSE_SCHEMA_V1, MEDIA_PROVIDER_OPERATIONS, MEDIA_PROVIDER_PROCESS_ID,
    MEDIA_PROVIDER_PROTOCOL_VERSION, PROTECTED_CONTENT_DECRYPT_PROVIDER_ID,
    PROTECTED_CONTENT_DECRYPT_PROVIDER_OPERATIONS, PROTECT_PROVIDER_OPERATIONS,
    PROTECT_PROVIDER_PROCESS_ID, PROTECT_PROVIDER_REQUEST_SCHEMA_V1,
    PROTECT_PROVIDER_RESPONSE_SCHEMA_V1,
};

pub(crate) fn require_protect_provider_status(status: &Value) -> anyhow::Result<()> {
    let data = require_exact_provider_status_data(
        status,
        "protect provider",
        &[
            "provider",
            "version",
            "configured",
            "supported_operations",
            "request_schema",
            "response_schema",
        ],
    )?;
    if data.get("provider").and_then(Value::as_str) != Some(PROTECT_PROVIDER_PROCESS_ID) {
        anyhow::bail!("protect provider status has an unsupported identity");
    }
    if data.get("configured").and_then(Value::as_bool) != Some(true) {
        anyhow::bail!("protect provider is not configured");
    }
    if data.get("request_schema").and_then(Value::as_str)
        != Some(PROTECT_PROVIDER_REQUEST_SCHEMA_V1)
        || data.get("response_schema").and_then(Value::as_str)
            != Some(PROTECT_PROVIDER_RESPONSE_SCHEMA_V1)
    {
        anyhow::bail!("protect provider status has unsupported protocol schemas");
    }
    require_exact_provider_operations(data, PROTECT_PROVIDER_OPERATIONS, "protect provider")
}

pub fn require_media_provider_status(status: &Value) -> anyhow::Result<()> {
    let data = require_exact_provider_status_data(
        status,
        "media-provider",
        &[
            "provider",
            "protocol_version",
            "version",
            "configured",
            "tools_available",
            "supported_operations",
        ],
    )?;
    if data.get("provider").and_then(Value::as_str) != Some(MEDIA_PROVIDER_PROCESS_ID) {
        anyhow::bail!("media-provider status has an unsupported provider identity");
    }
    if data.get("protocol_version").and_then(Value::as_str) != Some(MEDIA_PROVIDER_PROTOCOL_VERSION)
    {
        anyhow::bail!("media-provider status has an unsupported protocol version");
    }
    if data.get("configured").and_then(Value::as_bool) != Some(true) {
        anyhow::bail!("media-provider is not configured");
    }
    // Broken tools still register the provider, so every prepare names the
    // cause; the operator learns it here, at startup.
    match data.get("tools_available").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => tracing::warn!(
            "media tools unavailable: this Home cannot prepare video or audio until its operator reinstalls them"
        ),
        None => anyhow::bail!("media-provider status has an unsupported shape"),
    }
    require_exact_provider_operations(data, MEDIA_PROVIDER_OPERATIONS, "media-provider")
}

pub(crate) fn require_custody_provider_status(status: &Value) -> anyhow::Result<()> {
    // Plan B T2.1: a provider that holds a root set also lists its roots on
    // this local-plane status; an older provider does not.
    const FIELDS: [&str; 6] = [
        "provider",
        "version",
        "configured",
        "supported_operations",
        "request_schema",
        "response_schema",
    ];
    let lists_roots = status
        .get("data")
        .and_then(Value::as_object)
        .is_some_and(|data| data.contains_key("roots"));
    let with_roots: Vec<&str> = FIELDS.iter().copied().chain(["roots"]).collect();
    let data = require_exact_provider_status_data(
        status,
        "inactive custody provider",
        if lists_roots {
            &with_roots[..]
        } else {
            &FIELDS[..]
        },
    )?;
    if lists_roots {
        require_custody_root_statuses(data.get("roots"))?;
    }
    if data.get("provider").and_then(Value::as_str) != Some(CUSTODY_PROVIDER_ID) {
        anyhow::bail!("inactive custody provider status has an unsupported identity");
    }
    if data.get("configured").and_then(Value::as_bool) != Some(true) {
        anyhow::bail!("inactive custody provider is not configured");
    }
    if data.get("request_schema").and_then(Value::as_str)
        != Some(CUSTODY_PROVIDER_REQUEST_SCHEMA_V1)
        || data.get("response_schema").and_then(Value::as_str)
            != Some(CUSTODY_PROVIDER_RESPONSE_SCHEMA_V1)
    {
        anyhow::bail!("inactive custody provider status has unsupported protocol schemas");
    }
    require_exact_provider_operations(
        data,
        CUSTODY_PROVIDER_OPERATIONS,
        "inactive custody provider",
    )
}

/// Each entry is exactly `{path, node_public_key, configured, shares_held}`.
fn require_custody_root_statuses(roots: Option<&Value>) -> anyhow::Result<()> {
    let roots = roots
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("inactive custody provider root list is invalid"))?;
    for root in roots {
        let valid = root.as_object().is_some_and(|root| {
            root.len() == 4
                && root
                    .get("path")
                    .is_some_and(|path| path.is_null() || path.is_string())
                && root
                    .get("node_public_key")
                    .is_some_and(|key| key.is_null() || key.is_string())
                && root.get("configured").is_some_and(Value::is_boolean)
                && root
                    .get("shares_held")
                    .is_some_and(|held| held.is_null() || held.is_u64())
        });
        if !valid {
            anyhow::bail!("inactive custody provider root list is invalid");
        }
    }
    Ok(())
}

pub(crate) fn require_protected_content_decrypt_provider_status(
    status: &Value,
) -> anyhow::Result<()> {
    let data = require_exact_provider_status_data(
        status,
        "protected-content decrypt provider",
        &[
            "provider",
            "version",
            "configured",
            "supported_operations",
            "request_schema",
            "response_schema",
            "isolation_tier",
            "max_attestation_bytes",
            "attestation_supported",
        ],
    )?;
    if data.get("provider").and_then(Value::as_str) != Some(PROTECTED_CONTENT_DECRYPT_PROVIDER_ID) {
        anyhow::bail!("protected-content decrypt provider status has an unsupported identity");
    }
    if data.get("configured").and_then(Value::as_bool) != Some(true) {
        anyhow::bail!("protected-content decrypt provider is not configured");
    }
    if data.get("request_schema").and_then(Value::as_str)
        != Some(DECRYPT_PROVIDER_REQUEST_SCHEMA_V1)
        || data.get("response_schema").and_then(Value::as_str)
            != Some(DECRYPT_PROVIDER_RESPONSE_SCHEMA_V1)
    {
        anyhow::bail!("protected-content decrypt provider status has unsupported protocol schemas");
    }
    if data.get("isolation_tier").and_then(Value::as_str)
        != Some(
            elastos_protected_content_contracts::PlaybackIsolationTierV1::NativeSandboxed.as_str(),
        )
        || data.get("max_attestation_bytes").and_then(Value::as_u64)
            != Some(elastos_protected_content_contracts::MAX_TRUST_ATTESTATION_BYTES_V1 as u64)
        || data.get("attestation_supported").and_then(Value::as_bool) != Some(false)
    {
        anyhow::bail!(
            "protected-content decrypt provider status has unsupported isolation metadata"
        );
    }
    require_exact_provider_operations(
        data,
        PROTECTED_CONTENT_DECRYPT_PROVIDER_OPERATIONS,
        "protected-content decrypt provider",
    )
}

fn require_exact_provider_status_data<'a>(
    status: &'a Value,
    label: &str,
    expected_fields: &[&str],
) -> anyhow::Result<&'a serde_json::Map<String, Value>> {
    let status_object = status
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("{label} status is invalid"))?;
    if status_object.len() != 2
        || !status_object.contains_key("status")
        || !status_object.contains_key("data")
        || status.get("status").and_then(Value::as_str) != Some("ok")
    {
        anyhow::bail!("{label} status did not succeed");
    }
    let data = status
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("{label} status is missing data"))?;
    if data.len() != expected_fields.len()
        || expected_fields
            .iter()
            .any(|field| !data.contains_key(*field))
    {
        anyhow::bail!("{label} status has an unsupported shape");
    }
    // Release versions identify builds; protocol versions and schemas define compatibility.
    if data
        .get("version")
        .and_then(Value::as_str)
        .and_then(|version| semver::Version::parse(version).ok())
        .is_none()
    {
        anyhow::bail!("{label} status has an invalid release version");
    }
    Ok(data)
}

fn require_exact_provider_operations(
    data: &serde_json::Map<String, Value>,
    expected: &[&str],
    label: &str,
) -> anyhow::Result<()> {
    let supported_operations = data
        .get("supported_operations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("{label} status is missing supported operations"))?;
    if supported_operations.len() != expected.len()
        || supported_operations
            .iter()
            .zip(expected)
            .any(|(actual, expected)| actual.as_str() != Some(*expected))
    {
        anyhow::bail!("{label} status has unsupported operations");
    }
    Ok(())
}
