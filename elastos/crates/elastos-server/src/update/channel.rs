//! Release channel policy helpers and typed mismatch marker (#564).

use crate::sources::TrustedSource;

/// Typed marker for a signed release whose channel does not match the Home's subscription.
#[derive(Debug, Clone)]
pub struct ReleaseChannelMismatch {
    pub subscribed: String,
    pub offered: String,
    pub message: String,
}

impl std::fmt::Display for ReleaseChannelMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReleaseChannelMismatch {}

pub(crate) fn subscribed_channel(source: &TrustedSource) -> &str {
    let channel = source.channel.trim();
    if channel.is_empty() {
        "stable"
    } else {
        channel
    }
}

/// A canary subscription also follows final releases from its trusted publisher.
pub(super) fn additional_channel(subscribed: &str) -> Option<&'static str> {
    (subscribed == "canary").then_some("stable")
}

/// Preferred Carrier/HTTPS path for the channel head, falling back cleanly when absent.
pub(crate) fn channel_head_path(ch: &str) -> Option<String> {
    matches!(ch, "stable" | "canary").then(|| format!("channels/{ch}/release-head.json"))
}

/// Extracts `ReleaseChannelMismatch` anywhere along an error chain.
pub fn find_channel_mismatch(error: &anyhow::Error) -> Option<&ReleaseChannelMismatch> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ReleaseChannelMismatch>())
}

/// A canary subscription also follows the same publisher's stable releases, so
/// canary Homes reach each final release; every other subscription is exact.
pub fn verify_source_channel(source: &TrustedSource, signed_channel: &str) -> anyhow::Result<()> {
    let subscribed = subscribed_channel(source);
    if subscribed == signed_channel || additional_channel(subscribed) == Some(signed_channel) {
        return Ok(());
    }
    let message = format!(
        "Signed release channel '{signed_channel}' differs from trusted source '{name}' subscription '{subscribed}'. To follow '{signed_channel}' releases on this Home, run: elastos source switch-channel {quoted_name} {quoted_channel}, then try again.",
        name = source.name,
        quoted_name = crate::install_transaction::shell_quote(&source.name),
        quoted_channel = crate::install_transaction::shell_quote(signed_channel),
    );
    Err(anyhow::Error::new(ReleaseChannelMismatch {
        subscribed: subscribed.to_string(),
        offered: signed_channel.to_string(),
        message,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_source(channel: &str) -> TrustedSource {
        TrustedSource {
            name: "default".into(),
            publisher_dids: vec!["did:key:z6Mktest".into()],
            channel: channel.into(),
            discovery_uri: String::new(),
            connect_ticket: String::new(),
            gateways: Vec::new(),
            install_path: String::new(),
            installed_version: "2.0.2".into(),
            head_cid: String::new(),
            publisher_node_id: String::new(),
            ipns_name: String::new(),
        }
    }

    #[test]
    fn stable_mismatch_produces_typed_channel_error() {
        let stable = test_source("stable");
        let err = verify_source_channel(&stable, "canary").unwrap_err();
        let mismatch = find_channel_mismatch(&err).expect("typed channel mismatch");
        assert_eq!(mismatch.subscribed, "stable");
        assert_eq!(mismatch.offered, "canary");
        assert!(err.to_string().contains("switch-channel"));
        assert_eq!(
            channel_head_path(subscribed_channel(&stable)).as_deref(),
            Some("channels/stable/release-head.json")
        );
    }

    #[test]
    fn empty_channel_defaults_to_stable_and_canary_accepts_stable() {
        assert_eq!(subscribed_channel(&test_source("")), "stable");
        verify_source_channel(&test_source("canary"), "stable").unwrap();
    }
}
