//! Peer addresses: subnets, public-IP checks, peer exchange and the saved peer list.

use super::*;

/// Sled key prefix for persisting known peers
pub(super) const PEER_PREFIX: &[u8] = b"peer:";

/// Connection type for tracking inbound vs outbound peers
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConnectionType {
    Inbound,
    Outbound,
}

/// Evict old entries from a seen cache (HashMap<Hash, Instant>) when it exceeds max_size.
/// First removes entries older than 2 hours, then removes oldest entries if still over limit.
pub(super) fn evict_seen_cache(cache: &mut HashMap<Hash, Instant>, max_size: usize) {
    if cache.len() > max_size {
        let now = Instant::now();
        let two_hours = std::time::Duration::from_secs(2 * 60 * 60);
        cache.retain(|_, &mut timestamp| now.duration_since(timestamp) < two_hours);
        // If still over limit, remove oldest entries
        if cache.len() > max_size {
            let mut entries: Vec<(Hash, Instant)> = cache.iter().map(|(k, v)| (*k, *v)).collect();
            entries.sort_by_key(|(_, t)| *t);
            let to_remove = cache.len() - max_size + 1000;
            for (hash, _) in entries.into_iter().take(to_remove) {
                cache.remove(&hash);
            }
        }
    }
}

/// Extract /16 prefix from a socket address (first two octets of IPv4)
/// Returns None for IPv6 addresses (exempt from /16 bucketing)
pub(super) fn subnet_prefix_16(addr: &SocketAddr) -> Option<[u8; 2]> {
    match addr.ip() {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            // Localhost (127.0.0.0/8) is exempt from subnet limits for testing
            if octets[0] == 127 {
                return None;
            }
            Some([octets[0], octets[1]])
        }
        IpAddr::V6(_) => None, // IPv6 peers exempt from /16 bucketing
    }
}

/// Whether `ip` can be reached across the internet: not loopback, private, link-local,
/// carrier-grade NAT (100.64.0.0/10), unspecified, broadcast or documentation space.
pub(super) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_ip(IpAddr::V4(v4)),
            None => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local())
            }
        },
    }
}

/// The address that per-IP limits (bans, budgets, the orphan pool's per-peer cap)
/// are kept under (D-3). IPv4 as is, IPv4-mapped IPv6 as its IPv4 address, other
/// IPv6 as its /64: a single host is usually handed a whole /64 and can send from
/// any address in it, so keying by the full address would give it 2^64 budgets.
pub(crate) fn peer_ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from_bits(
                v6.to_bits() & !(u64::MAX as u128),
            )),
        },
    }
}

/// Whether peer exchange may pass `addr` to, or take it from, the peer at `via`.
/// Public addresses always. A private or loopback address only between peers that
/// are themselves private: a node behind NAT advertises an address (such as its
/// Docker address) that peers across the internet cannot reach, and dialling it
/// only times out. Local networks, all on private addresses, keep peer exchange.
/// An address no node can be dialled at (unspecified, broadcast, multicast, port 0)
/// never: a dial to 0.0.0.0 reaches this host itself on Linux.
pub(super) fn peer_exchange_allows(addr: &SocketAddr, via: &SocketAddr) -> bool {
    let dialable = addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr.ip(), IpAddr::V4(v4) if v4.is_broadcast());
    dialable && (is_public_ip(addr.ip()) || !is_public_ip(via.ip()))
}

/// Log peer diversity statistics
/// Called periodically or on peer count changes to monitor subnet diversity
pub(super) fn log_peer_diversity(peer_count: usize, subnet_counts: &HashMap<[u8; 2], usize>) {
    let unique_subnets = subnet_counts.len();
    info!(
        "Peer diversity: {} peers across {} /16 subnets",
        peer_count, unique_subnets
    );

    if peer_count > 0 && !subnet_counts.is_empty() {
        // Find the most common subnet
        let (most_common_prefix, most_common_count) = subnet_counts
            .iter()
            .max_by_key(|(_, count)| *count)
            .map(|(prefix, count)| (*prefix, *count))
            .unwrap_or(([0, 0], 0));

        let percentage = (most_common_count as f64 / peer_count as f64) * 100.0;

        if most_common_count > peer_count / 2 {
            warn!(
                "Low peer diversity: {:.1}% of peers from subnet {}.{}.0.0/16",
                percentage, most_common_prefix[0], most_common_prefix[1]
            );
        }
    }
}

/// Persist a peer address to sled storage for reconnection on restart, with the
/// node ID it proved, so the reconnection is pinned to that ID (D5-4).
pub(super) async fn persist_peer(
    blockchain: &Arc<RwLock<Blockchain>>,
    addr: &SocketAddr,
    node_id: &crate::quic_transport::NodeId,
) {
    if let Some(db) = blockchain.read().await.database() {
        let key = [PEER_PREFIX, addr.to_string().as_bytes()].concat();
        if let Err(e) = db.insert_raw(key, node_id.0.to_vec()) {
            warn!("Failed to persist peer {}: {}", addr, e);
        } else {
            debug!("Persisted peer {} to sled storage", addr);
        }
    }
}

/// Remove a peer address from sled storage.
pub(super) async fn remove_persisted_peer(blockchain: &Arc<RwLock<Blockchain>>, addr: &SocketAddr) {
    if let Some(db) = blockchain.read().await.database() {
        let key = [PEER_PREFIX, addr.to_string().as_bytes()].concat();
        if let Err(e) = db.remove_raw(&key) {
            warn!("Failed to remove persisted peer {}: {}", addr, e);
        } else {
            debug!("Removed persisted peer {} from sled storage", addr);
        }
    }
}

/// Load persisted peers from sled storage, each with the node ID it proved when
/// it was saved (none for peers saved before D5-4).
pub(super) async fn load_persisted_peers(
    blockchain: &Arc<RwLock<Blockchain>>,
) -> Vec<(SocketAddr, Option<crate::quic_transport::NodeId>)> {
    let mut peers = Vec::new();
    if let Some(db) = blockchain.read().await.database() {
        for (key, value) in db.scan_prefix_bytes(PEER_PREFIX) {
            let key_str = String::from_utf8_lossy(&key);
            let addr_str = key_str.strip_prefix("peer:").unwrap_or(&key_str);
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                let node_id = <[u8; 32]>::try_from(value.as_slice())
                    .ok()
                    .map(crate::types::Hash);
                peers.push((addr, node_id));
            }
        }
        if !peers.is_empty() {
            info!("Loaded {} persisted peers from sled storage", peers.len());
        }
    }
    peers
}

/// Parse a peer as `IP:PORT` or, pinned to a node ID (D5-4), as
/// `<node ID, 64 hex digits>@IP:PORT`.
pub fn parse_peer(
    peer: &str,
) -> Result<(SocketAddr, Option<crate::quic_transport::NodeId>), String> {
    let (node_id, addr) = match peer.split_once('@') {
        Some((id, addr)) => {
            let bytes = hex::decode(id.strip_prefix("0x").unwrap_or(id))
                .map_err(|_| format!("node ID '{}' is not hex", id))?;
            let bytes = <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| format!("node ID '{}' is not 32 bytes", id))?;
            (Some(crate::types::Hash(bytes)), addr)
        }
        None => (None, peer),
    };
    let addr = addr
        .parse::<SocketAddr>()
        .map_err(|_| format!("'{}' is not IP:PORT", addr))?;
    Ok((addr, node_id))
}

/// Write a peer the way `parse_peer` reads it.
pub fn format_peer(addr: SocketAddr, node_id: Option<crate::quic_transport::NodeId>) -> String {
    match node_id {
        Some(id) => format!("{}@{}", hex::encode(id.0), addr),
        None => addr.to_string(),
    }
}
