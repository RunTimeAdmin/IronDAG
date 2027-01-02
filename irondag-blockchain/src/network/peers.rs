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

/// Most connections this node keeps with one IPv4 address, inbound and outbound
/// together. Loopback is exempt, as for the /16 limit.
pub(super) const MAX_CONNECTIONS_PER_IP: usize = 4;

/// Whether `addr`'s IPv4 address already has `MAX_CONNECTIONS_PER_IP` connections
/// among `open`, not counting one to `addr` itself, which a new connection replaces.
pub(super) fn ip_is_full(addr: SocketAddr, open: impl IntoIterator<Item = SocketAddr>) -> bool {
    let IpAddr::V4(ip) = addr.ip() else {
        return false;
    };
    if ip.is_loopback() {
        return false;
    }
    open.into_iter()
        .filter(|a| *a != addr && a.ip() == addr.ip())
        .count()
        >= MAX_CONNECTIONS_PER_IP
}

/// Whether the `slots` for inbound peers are taken, not counting the connection to
/// `addr` itself, which is already recorded when this is asked. Loopback is exempt.
pub(super) fn inbound_is_full(
    addr: SocketAddr,
    connections: &HashMap<SocketAddr, ConnectionType>,
    slots: usize,
) -> bool {
    if matches!(addr.ip(), IpAddr::V4(ip) if ip.is_loopback()) {
        return false;
    }
    connections
        .iter()
        .filter(|(a, &direction)| **a != addr && direction == ConnectionType::Inbound)
        .count()
        >= slots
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

/// The connected peer to ask for addresses this round. Each has one turn before any has
/// a second, and `asked` holds those that had theirs.
pub(super) fn next_peer_to_ask(
    connected: &[SocketAddr],
    asked: &mut HashSet<SocketAddr>,
) -> Option<SocketAddr> {
    asked.retain(|peer| connected.contains(peer));
    if asked.len() == connected.len() {
        asked.clear();
    }
    let next = connected.iter().find(|p| !asked.contains(p)).copied()?;
    asked.insert(next);
    Some(next)
}

/// The /16 subnet that more than half of the connected peers share, with its share
/// in percent. None when no subnet holds more than half.
pub(super) fn dominant_subnet(connected: &[SocketAddr]) -> Option<([u8; 2], f64)> {
    let mut subnet_counts: HashMap<[u8; 2], usize> = HashMap::new();
    for prefix in connected.iter().filter_map(subnet_prefix_16) {
        *subnet_counts.entry(prefix).or_insert(0) += 1;
    }
    let (prefix, count) = subnet_counts.into_iter().max_by_key(|(_, count)| *count)?;
    (count > connected.len() / 2).then(|| (prefix, count as f64 * 100.0 / connected.len() as f64))
}

/// Log how the connected peers spread over /16 subnets, after a peer connects.
/// Counted from the connections themselves: the subnet counts kept for the limit also
/// hold a place for a dial still in progress, so dividing them by the connected peers
/// gave more than 100% while two nodes dialled each other.
pub(super) fn log_peer_diversity(connected: &[SocketAddr]) {
    let subnets: HashSet<[u8; 2]> = connected.iter().filter_map(subnet_prefix_16).collect();
    info!(
        "Peer diversity: {} peers across {} /16 subnets",
        connected.len(),
        subnets.len()
    );
    if let Some((prefix, percentage)) = dominant_subnet(connected) {
        warn!(
            "Low peer diversity: {:.1}% of peers from subnet {}.{}.0.0/16",
            percentage, prefix[0], prefix[1]
        );
    }
}

/// Persist a peer address to storage for reconnection on restart, with the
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
            debug!("Persisted peer {} to storage", addr);
        }
    }
}

/// Remove a peer address from storage.
pub(super) async fn remove_persisted_peer(blockchain: &Arc<RwLock<Blockchain>>, addr: &SocketAddr) {
    if let Some(db) = blockchain.read().await.database() {
        let key = [PEER_PREFIX, addr.to_string().as_bytes()].concat();
        if let Err(e) = db.remove_raw(&key) {
            warn!("Failed to remove persisted peer {}: {}", addr, e);
        } else {
            debug!("Removed persisted peer {} from storage", addr);
        }
    }
}

/// Load persisted peers from storage, each with the node ID it proved when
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
            info!("Loaded {} persisted peers from storage", peers.len());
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
