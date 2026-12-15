use super::{ContentProvider, CONTENT_ADMISSION_DOMAIN};
use elastos_runtime::provider::ProviderError;
use serde_json::{json, Value};

pub(crate) const MINT_HANDOFF_PROTOCOL: &str = "elastos.protected-content.mint-handoff/v1";

impl ContentProvider {
    pub(super) fn sign_admission_receipt(
        &self,
        request: &Value,
        admission: &mut Value,
    ) -> Result<Value, ProviderError> {
        if request["mint_handoff_protocol"].as_str() == Some(MINT_HANDOFF_PROTOCOL) {
            admission["mint_handoff_protocol"] = json!(MINT_HANDOFF_PROTOCOL);
        }
        let (signing_key, _) =
            elastos_identity::load_or_create_did(&self.data_dir).map_err(|err| {
                ProviderError::Provider(format!(
                    "content admission receipt signer unavailable: {err}"
                ))
            })?;
        let payload = serde_json::to_string(admission).map_err(|err| {
            ProviderError::Provider(format!("content admission receipt encode failed: {err}"))
        })?;
        let (signature, signer_did) = crate::crypto::domain_separated_sign(
            &signing_key,
            CONTENT_ADMISSION_DOMAIN,
            payload.as_bytes(),
        );
        Ok(json!({
            "payload": admission,
            "signature": signature,
            "signer_did": signer_did,
        }))
    }
}
