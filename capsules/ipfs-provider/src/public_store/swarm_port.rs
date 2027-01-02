//! Deterministic public IPFS swarm port selection and multiaddr inspection (#702).

use super::{PUBLIC_FALLBACK_PORT_COUNT, PUBLIC_FALLBACK_PORT_START};
use serde_json::Value;
use sha2::Digest as _;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Extracts a non-zero TCP/UDP listen port from a direct multiaddr, ignoring relay circuits.
pub(crate) fn parse_multiaddr_swarm_port(addr: &str) -> Option<u16> {
    if addr.contains("/p2p-circuit") {
        return None;
    }
    let parts: Vec<&str> = addr.split('/').collect();
    for pair in parts.windows(2) {
        if matches!(pair[0], "tcp" | "udp") {
            if let Ok(port) = pair[1].parse::<u16>() {
                if port != 0 {
                    return Some(port);
                }
            }
        }
    }
    None
}

/// Reads Kubo's actual bound swarm port from `/api/v0/id` `Addresses` (preferring TCP).
pub(super) fn bound_swarm_port_from_id(id: &Value) -> Option<u16> {
    let addrs = id.get("Addresses").and_then(Value::as_array)?;
    let tcp_port = addrs.iter().filter_map(Value::as_str).find_map(|addr| {
        addr.contains("/tcp/")
            .then(|| parse_multiaddr_swarm_port(addr))
            .flatten()
    });
    tcp_port.or_else(|| {
        addrs
            .iter()
            .filter_map(Value::as_str)
            .find_map(parse_multiaddr_swarm_port)
    })
}

fn canonical_repo_key(repo: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(repo) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (repo.parent(), repo.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    repo.to_path_buf()
}

/// Checks whether `/api/v0/id` `Addresses` includes every required non-relay transport
/// (`ip4/tcp`, `ip4/udp`, and when this host has working IPv6, `ip6/tcp`, `ip6/udp`)
/// bound to `expected_port`. Returns `"Addresses"` if `Addresses` is missing or not an array,
/// or the first missing listener description, if any.
pub(super) fn missing_required_swarm_binding(
    id: &Value,
    expected_port: u16,
    require_ipv6: bool,
) -> Option<&'static str> {
    let Some(addrs) = id.get("Addresses").and_then(Value::as_array) else {
        return Some("Addresses");
    };
    let bound_on = |prefix: &str, proto: &str| {
        addrs.iter().filter_map(Value::as_str).any(|addr| {
            addr.starts_with(prefix)
                && addr.contains(proto)
                && parse_multiaddr_swarm_port(addr) == Some(expected_port)
        })
    };
    if !bound_on("/ip4/", "/tcp/") {
        return Some("ip4/tcp");
    }
    if !bound_on("/ip4/", "/udp/") {
        return Some("ip4/udp");
    }
    if require_ipv6 {
        if !bound_on("/ip6/", "/tcp/") {
            return Some("ip6/tcp");
        }
        if !bound_on("/ip6/", "/udp/") {
            return Some("ip6/udp");
        }
    }
    None
}

/// Whether IPv6 listeners can be expected to stay up here: IPv6 sockets bind,
/// and the host routes public IPv6. Without a route, Kubo closes its own QUIC
/// listener on its first IPv6 dial, while IPv4 keeps working. Connecting a UDP
/// socket only looks up the route; nothing is sent (`2001:db8::/32` is the
/// documentation range).
pub(super) fn ipv6_swarm_available() -> bool {
    std::net::TcpListener::bind(("::", 0)).is_ok()
        && std::net::UdpSocket::bind(("::", 0))
            .is_ok_and(|socket| socket.connect("[2001:db8::1]:9").is_ok())
}

/// Maps `repo` to a deterministic starting port in `4100..=4899` so restarts probe the
/// same fallback slot when the preferred port (4001) is occupied.
pub(crate) fn deterministic_fallback_port_slot(repo: &Path) -> u16 {
    let canonical = canonical_repo_key(repo);
    let mut preimage = Vec::from(&b"elastos.public-ipfs.swarm-port.v1\0"[..]);
    preimage.extend_from_slice(canonical.to_string_lossy().as_bytes());
    let digest = sha2::Sha256::digest(&preimage);
    let idx = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
        % u32::from(PUBLIC_FALLBACK_PORT_COUNT);
    PUBLIC_FALLBACK_PORT_START + (idx as u16)
}

/// Selects the preferred port when free (and not excluded) or probes `4100..=4899`
/// deterministically starting at the repo's SHA-256 slot. Never selects `/tcp/0`.
pub(crate) fn select_public_swarm_port_excluding(
    preferred: u16,
    repo: &Path,
    excluded: &BTreeSet<u16>,
) -> Result<(u16, bool), String> {
    if !excluded.contains(&preferred) && swarm_port_free(preferred).is_ok() {
        return Ok((preferred, false));
    }
    let base = deterministic_fallback_port_slot(repo) - PUBLIC_FALLBACK_PORT_START;
    for offset in 0..PUBLIC_FALLBACK_PORT_COUNT {
        let port = PUBLIC_FALLBACK_PORT_START + ((base + offset) % PUBLIC_FALLBACK_PORT_COUNT);
        if port == preferred || excluded.contains(&port) {
            continue;
        }
        if swarm_port_free(port).is_ok() {
            return Ok((port, true));
        }
    }
    Err(format!(
        "The public IPFS swarm port {preferred} and all fallback ports 4100-4899 are in use"
    ))
}

#[cfg(test)]
pub(crate) fn select_public_swarm_port(preferred: u16, repo: &Path) -> Result<(u16, bool), String> {
    select_public_swarm_port_excluding(preferred, repo, &BTreeSet::new())
}

/// Returns `Ok(())` when both IPv4 and (where available) IPv6 TCP and UDP are bindable on `port`.
pub(crate) fn swarm_port_free(port: u16) -> Result<(), String> {
    let tcp = std::net::TcpListener::bind(("0.0.0.0", port)).map(drop);
    let udp = std::net::UdpSocket::bind(("0.0.0.0", port)).map(drop);
    let busy_v6 = matches!(
        std::net::TcpListener::bind(("::", port)),
        Err(ref err) if err.kind() == std::io::ErrorKind::AddrInUse
    ) || matches!(
        std::net::UdpSocket::bind(("::", port)),
        Err(ref err) if err.kind() == std::io::ErrorKind::AddrInUse
    );
    if busy_v6 {
        return Err(format!("The public IPFS swarm port {port} is in use"));
    }
    tcp.and(udp)
        .map_err(|error| format!("The public IPFS swarm port {port} is in use ({error})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_public_swarm_port_skips_excluded_ports_deterministically() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("ipfs-public");
        // Call `select_public_swarm_port` directly on a fresh non-ephemeral port
        // (outside Linux 32768..=60999, macOS 49152..=65535, and 4100..4900) so we
        // never probe the same port twice back-to-back while concurrent tests
        // spawn child processes on macOS (which lacks atomic `SOCK_CLOEXEC`).
        let (preferred, first) = (24100u16..24900)
            .find_map(|port| {
                let (selected, busy) = select_public_swarm_port(port, &repo).ok()?;
                (!busy).then_some((port, selected))
            })
            .expect("select_public_swarm_port should pick a free non-ephemeral preferred port");
        assert_eq!(first, preferred);

        let mut excluded = BTreeSet::new();
        excluded.insert(preferred);
        let (fallback_a, fallback_a_busy) =
            select_public_swarm_port_excluding(preferred, &repo, &excluded).unwrap();
        assert!(fallback_a_busy);
        assert_ne!(fallback_a, preferred);
        assert!((PUBLIC_FALLBACK_PORT_START
            ..PUBLIC_FALLBACK_PORT_START + PUBLIC_FALLBACK_PORT_COUNT)
            .contains(&fallback_a));

        excluded.insert(fallback_a);
        let (fallback_b, fallback_b_busy) =
            select_public_swarm_port_excluding(preferred, &repo, &excluded).unwrap();
        assert!(fallback_b_busy);
        assert_ne!(fallback_b, preferred);
        assert_ne!(fallback_b, fallback_a);
    }

    #[test]
    fn ipv6_listeners_are_not_required_on_a_host_without_an_ipv6_route() {
        // Hosts differ, so this asserts only on the kind it is about: IPv6
        // sockets open, but nothing routes them.
        let socket = std::net::UdpSocket::bind(("::", 0));
        if socket.is_ok_and(|socket| socket.connect("[2606:4700:4700::1111]:53").is_err()) {
            assert!(!ipv6_swarm_available());
        }
    }

    #[test]
    fn missing_required_swarm_binding_catches_each_single_listener_omission() {
        let port = 4321;
        let full = serde_json::json!({
            "Addresses": [
                format!("/ip4/127.0.0.1/tcp/{port}/p2p/12D3KooWTest"),
                format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/12D3KooWTest"),
                format!("/ip6/::1/tcp/{port}/p2p/12D3KooWTest"),
                format!("/ip6/::1/udp/{port}/quic-v1/p2p/12D3KooWTest"),
            ]
        });
        assert_eq!(missing_required_swarm_binding(&full, port, true), None);

        for (omit_idx, expected) in [
            (0usize, "ip4/tcp"),
            (1usize, "ip4/udp"),
            (2usize, "ip6/tcp"),
            (3usize, "ip6/udp"),
        ] {
            let mut addrs = full["Addresses"].as_array().unwrap().clone();
            addrs.remove(omit_idx);
            let partial = serde_json::json!({ "Addresses": addrs });
            assert_eq!(
                missing_required_swarm_binding(&partial, port, true),
                Some(expected)
            );
        }
        // Without IPv6 requirement, omitting ip6 addresses is permitted.
        let v4_only = serde_json::json!({
            "Addresses": [
                format!("/ip4/127.0.0.1/tcp/{port}/p2p/12D3KooWTest"),
                format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/12D3KooWTest"),
            ]
        });
        assert_eq!(missing_required_swarm_binding(&v4_only, port, false), None);

        // Missing or wrong-type Addresses must fail closed rather than looking complete.
        assert_eq!(
            missing_required_swarm_binding(&serde_json::json!({}), port, false),
            Some("Addresses")
        );
        assert_eq!(
            missing_required_swarm_binding(&serde_json::json!({"Addresses": "bad"}), port, true),
            Some("Addresses")
        );
    }
}
