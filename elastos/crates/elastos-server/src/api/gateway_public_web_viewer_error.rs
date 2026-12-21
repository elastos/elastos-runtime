//! How the public viewer answers a failure: its error type, the HTTP
//! answer each one gets, and the logged 502.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicWebViewerError {
    InvalidConfig(&'static str),
    BadRequest(&'static str),
    Unauthorized,
    Forbidden,
    /// A viewing session whose rights were lost while it was open. Still a
    /// 403, with a stable code so the viewer can say the access ended.
    AccessEnded,
    NotFound,
    /// Prepare named an item this Home holds no listing for. Still a 404,
    /// with a stable code and a short hint; it names nothing beyond that.
    NotListedHere,
    PoolUnresolved,
    /// Prepare named this Home's own item while the network is still
    /// finalizing its mint. A 409 with when it should be ready.
    PendingFinality {
        ready_at: u64,
        minutes: u64,
    },
    TooManyRequests(u64),
    Capacity,
    RangeNotSatisfiable(u64),
    Backend,
}

impl fmt::Display for PublicWebViewerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) | Self::BadRequest(message) => {
                formatter.write_str(message)
            }
            Self::Unauthorized => formatter.write_str("authentication required"),
            Self::Forbidden | Self::AccessEnded => formatter.write_str("access denied"),
            Self::NotFound | Self::NotListedHere => formatter.write_str("not found"),
            Self::PoolUnresolved => formatter.write_str("hosting pool unavailable"),
            Self::PendingFinality { minutes, .. } => write!(
                formatter,
                "still finalizing on the network, ready in about {minutes} minute{}",
                if *minutes == 1 { "" } else { "s" }
            ),
            Self::TooManyRequests(_) => formatter.write_str("request rate exceeded"),
            Self::Capacity => formatter.write_str("viewer capacity reached"),
            Self::RangeNotSatisfiable(_) => formatter.write_str("requested range is unavailable"),
            Self::Backend => formatter.write_str("viewer backend unavailable"),
        }
    }
}

impl std::error::Error for PublicWebViewerError {}

/// A Home-side failure, answered as 502. It is logged with the step that
/// failed so every 502 has a named cause in the Home log. The text is the
/// error's own; no signature, key or token is part of it.
pub(crate) fn backend_failure(
    step: &'static str,
    error: &dyn std::fmt::Display,
) -> PublicWebViewerError {
    tracing::warn!(step, error = %format_args!("{error:#}"), "public viewer: a step failed");
    PublicWebViewerError::Backend
}

/// [`backend_failure`] as a `map_err` adapter.
pub(crate) fn backend_step<E: std::fmt::Display>(
    step: &'static str,
) -> impl FnOnce(E) -> PublicWebViewerError {
    move |error| backend_failure(step, &error)
}

impl PublicWebViewerError {
    /// This Home's own item, final at about `ready_at`. The minutes are
    /// rounded up and never below one.
    pub(crate) fn pending_finality(ready_at: u64, now: u64) -> Self {
        Self::PendingFinality {
            ready_at,
            minutes: ready_at.saturating_sub(now).div_ceil(60).max(1),
        }
    }

    pub(in crate::api) fn response(&self) -> Response {
        let (status, message) = match self {
            Self::InvalidConfig(_) | Self::BadRequest(_) => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, self.to_string()),
            Self::Forbidden | Self::AccessEnded => (StatusCode::FORBIDDEN, self.to_string()),
            Self::NotFound | Self::NotListedHere => (StatusCode::NOT_FOUND, self.to_string()),
            Self::PoolUnresolved => (StatusCode::SERVICE_UNAVAILABLE, self.to_string()),
            Self::PendingFinality { .. } => (StatusCode::CONFLICT, self.to_string()),
            Self::TooManyRequests(_) | Self::Capacity => {
                (StatusCode::TOO_MANY_REQUESTS, self.to_string())
            }
            Self::RangeNotSatisfiable(_) => (StatusCode::RANGE_NOT_SATISFIABLE, self.to_string()),
            Self::Backend => (
                StatusCode::BAD_GATEWAY,
                "viewer backend unavailable".to_string(),
            ),
        };
        let body = match self {
            Self::NotListedHere => json!({
                "error": message,
                "code": "item_not_listed_here",
                "hint": "This Home does not list this item yet. Its owner can add it in \
                         Marketplace with Add listing, using the item's listing link.",
            }),
            Self::PoolUnresolved => {
                json!({"error": message,"code":"pool_unresolved","hint":"Try again in one minute."})
            }
            Self::AccessEnded => json!({ "error": message, "code": "access_ended" }),
            Self::PendingFinality { ready_at, .. } => json!({
                "error": message,
                "code": "pending_finality",
                "ready_at": ready_at,
            }),
            _ => json!({ "error": message }),
        };
        let mut response = (status, Json(body)).into_response();
        let retry_after = match self {
            Self::TooManyRequests(seconds) => Some((*seconds).max(1)),
            Self::Capacity => Some(1),
            Self::PoolUnresolved => Some(60),
            _ => None,
        };
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from(seconds));
        }
        if matches!(self, Self::Unauthorized) {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"public-viewer\""),
            );
        }
        if let Self::RangeNotSatisfiable(total) = self {
            if let Ok(value) = HeaderValue::from_str(&format!("bytes */{total}")) {
                response.headers_mut().insert(CONTENT_RANGE, value);
            }
        }
        response
    }
}
