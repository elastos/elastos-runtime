//! The Sign-In with Ethereum message the public viewer issues and accepts,
//! and the RFC 3339 times inside it.

use super::*;

pub(super) struct ParsedSiwe<'a> {
    pub(super) domain: &'a str,
    pub(super) wallet: String,
    pub(super) uri: &'a str,
    pub(super) chain_id: u64,
    pub(super) nonce: &'a str,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) mint_id: Option<&'a str>,
}

pub(super) fn siwe_message(
    config: &PublicWebViewerConfig,
    wallet: &str,
    mint_id: Option<&str>,
    origin: &str,
    nonce: &str,
    issued_at: u64,
    expires_at: u64,
) -> String {
    let request_id = mint_id
        .map(|mint| format!("\nRequest ID: {mint}"))
        .unwrap_or_default();
    format!(
        "{} wants you to sign in with your Ethereum account:\n{}\n\n{}\n\nURI: {}\nVersion: 1\nChain ID: {}\nNonce: {}\nIssued At: {}\nExpiration Time: {}{}",
        config.siwe_domain,
        wallet,
        SIWE_STATEMENT,
        origin,
        config.expected_chain_id,
        nonce,
        format_rfc3339(issued_at),
        format_rfc3339(expires_at),
        request_id,
    )
}

pub(super) fn parse_siwe(message: &str) -> Result<ParsedSiwe<'_>, PublicWebViewerError> {
    if message.len() > MAX_MESSAGE_BYTES || message.contains('\r') {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE message"));
    }
    let lines: Vec<_> = message.lines().collect();
    if !(lines.len() == 11 || lines.len() == 12)
        || lines[1].is_empty()
        || !lines[2].is_empty()
        || lines[3] != SIWE_STATEMENT
        || !lines[4].is_empty()
        || lines[6] != "Version: 1"
    {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE message"));
    }
    let domain = lines[0]
        .strip_suffix(" wants you to sign in with your Ethereum account:")
        .filter(|domain| !domain.is_empty())
        .ok_or(PublicWebViewerError::BadRequest("invalid SIWE message"))?;
    let wallet = normalize_wallet(lines[1])?;
    let uri = field(lines[5], "URI: ")?;
    validate_configured_origin(uri)
        .map_err(|_| PublicWebViewerError::BadRequest("invalid SIWE URI"))?;
    let chain_id = field(lines[7], "Chain ID: ")?
        .parse()
        .map_err(|_| PublicWebViewerError::BadRequest("invalid SIWE chain id"))?;
    let nonce = field(lines[8], "Nonce: ")?;
    if nonce.len() != 64 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE nonce"));
    }
    let issued_at = parse_rfc3339(field(lines[9], "Issued At: ")?)?;
    let expires_at = parse_rfc3339(field(lines[10], "Expiration Time: ")?)?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_NONCE_TTL_SECS {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE time window"));
    }
    let mint_id = lines
        .get(11)
        .map(|line| field(line, "Request ID: "))
        .transpose()?;
    if let Some(mint_id) = mint_id {
        validate_mint_id(mint_id)?;
    }
    Ok(ParsedSiwe {
        domain,
        wallet,
        uri,
        chain_id,
        nonce,
        issued_at,
        expires_at,
        mint_id,
    })
}

pub(super) fn field<'a>(line: &'a str, prefix: &str) -> Result<&'a str, PublicWebViewerError> {
    line.strip_prefix(prefix)
        .filter(|value| !value.is_empty())
        .ok_or(PublicWebViewerError::BadRequest("invalid SIWE message"))
}

pub(super) fn format_rfc3339(timestamp: u64) -> String {
    let days = (timestamp / 86_400) as i64;
    let seconds = timestamp % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

pub(super) fn parse_rfc3339(value: &str) -> Result<u64, PublicWebViewerError> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE timestamp"));
    }
    let number = |start: usize, end: usize| {
        std::str::from_utf8(&bytes[start..end])
            .ok()
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or(PublicWebViewerError::BadRequest("invalid SIWE timestamp"))
    };
    let year = number(0, 4)? as i32;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE timestamp"));
    }
    let days = days_from_civil(year, month, day);
    let timestamp = days
        .checked_mul(86_400)
        .and_then(|base| base.checked_add((hour * 3600 + minute * 60 + second) as i64))
        .and_then(|value| u64::try_from(value).ok())
        .ok_or(PublicWebViewerError::BadRequest("invalid SIWE timestamp"))?;
    if format_rfc3339(timestamp) != value {
        return Err(PublicWebViewerError::BadRequest("invalid SIWE timestamp"));
    }
    Ok(timestamp)
}

pub(super) fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

// Howard Hinnant's civil calendar algorithms, with day zero at 1970-01-01.
pub(super) fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let adjusted_year = year - i32::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month as i32 + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day as i32 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era - 719_468) as i64
}

pub(super) fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = (year_of_era + era * 400) as i32;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i32::from(month <= 2);
    (year, month as u32, day as u32)
}
