use crate::config::{AdapterConfig, ConfiguredOffer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OfferSlot {
    Active(ConfiguredOffer),
    Retiring(ConfiguredOffer),
}

impl OfferSlot {
    pub(crate) fn offer(&self) -> &ConfiguredOffer {
        match self {
            Self::Active(offer) | Self::Retiring(offer) => offer,
        }
    }

    #[cfg(test)]
    pub(crate) fn offer_mut(&mut self) -> &mut ConfiguredOffer {
        match self {
            Self::Active(offer) | Self::Retiring(offer) => offer,
        }
    }

    pub(crate) fn active_enabled(&self) -> Option<&ConfiguredOffer> {
        match self {
            Self::Active(offer) if offer.enabled => Some(offer),
            Self::Active(_) | Self::Retiring(_) => None,
        }
    }

    pub(crate) fn is_retiring(&self) -> bool {
        matches!(self, Self::Retiring(_))
    }
}

const HOME_OWNED_HOSTED_CHAT_URLS: &[&str] = &[
    "https://openrouter.ai/api/v1/chat/completions",
    "https://api.venice.ai/api/v1/chat/completions",
    "https://openrouter.ai/api/alpha/decisions",
];

pub(crate) fn is_home_owned_hosted_offer(offer: &ConfiguredOffer) -> bool {
    let (AdapterConfig::OpenAiCompatibleText { api_url, .. }
    | AdapterConfig::OpenRouterDecisions { api_url, .. }) = &offer.adapter
    else {
        return false;
    };
    HOME_OWNED_HOSTED_CHAT_URLS.contains(&api_url.as_str())
}

// Held workers retain their cloned credentials; new dispatches use the refreshed
// key. Every execution and disclosure field must keep its exact value.
pub(crate) fn hosted_key_only_replace(old: &ConfiguredOffer, proposed: &ConfiguredOffer) -> bool {
    let mut proposed = proposed.clone();
    match (&old.adapter, &mut proposed.adapter) {
        (
            AdapterConfig::OpenAiCompatibleText { api_key, .. },
            AdapterConfig::OpenAiCompatibleText {
                api_key: next_key, ..
            },
        )
        | (
            AdapterConfig::OpenRouterDecisions { api_key, .. },
            AdapterConfig::OpenRouterDecisions {
                api_key: next_key, ..
            },
        ) => *next_key = api_key.clone(),
        _ => return false,
    }
    &proposed == old
}

pub(crate) fn home_owned_hosted_key_model_replace(
    old: &ConfiguredOffer,
    proposed: &ConfiguredOffer,
) -> bool {
    if !is_home_owned_hosted_offer(old)
        || !is_home_owned_hosted_offer(proposed)
        || old.id != proposed.id
    {
        return false;
    }
    let mut proposed = proposed.clone();
    match (&old.adapter, &mut proposed.adapter) {
        (
            AdapterConfig::OpenAiCompatibleText {
                api_key,
                model,
                hosted,
                ..
            },
            AdapterConfig::OpenAiCompatibleText {
                api_key: next_key,
                model: next_model,
                hosted: next_hosted,
                ..
            },
        )
        | (
            AdapterConfig::OpenRouterDecisions {
                api_key,
                model,
                hosted,
                ..
            },
            AdapterConfig::OpenRouterDecisions {
                api_key: next_key,
                model: next_model,
                hosted: next_hosted,
                ..
            },
        ) => {
            *next_key = api_key.clone();
            *next_model = model.clone();
            next_hosted.model_privacy = hosted.model_privacy.clone();
        }
        _ => return false,
    }
    if let (
        AdapterConfig::OpenRouterDecisions {
            expected_response_model,
            ..
        },
        AdapterConfig::OpenRouterDecisions {
            expected_response_model: next,
            ..
        },
    ) = (&old.adapter, &mut proposed.adapter)
    {
        *next = expected_response_model.clone();
    }
    proposed.title = old.title.clone();
    &proposed == old
}
