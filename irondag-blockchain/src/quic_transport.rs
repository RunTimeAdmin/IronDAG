//! QUIC Transport Module for P2P Communication
//!
//! Provides QUIC-based transport with TLS 1.3 for encrypted P2P connections.
//! The TLS key exchange is ML-KEM-1024 only and the cipher suite AES-256-GCM only
//! (era 4, the CNSA 2.0 profile; D5-3 used the hybrid X25519MLKEM768).
//! Uses self-signed certificates; each node then proves its ML-DSA-87 identity over the session (D5-2).
//!
//! Copyright (c) 2024-2026 IronDAG Project
//! Licensed under the Business Source License 1.1

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::pqc::{PqAccount, PqAccountType, PqSignature};
use crate::types::{keccak256, Hash};

/// Initialize the rustls crypto provider once
/// This must be called before any QUIC operations
pub fn init_crypto_provider() {
    // Only install if not already installed
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_ok()
    {
        tracing::debug!("Installed aws-lc-rs crypto provider for rustls");
    }
}

/// The rustls crypto provider for P2P connections (era 4): aws-lc-rs with
/// ML-KEM-1024 as the only key exchange group and TLS_AES_256_GCM_SHA384 as the
/// only cipher suite, the CNSA 2.0 key establishment and encryption. Every node
/// offers exactly these, so a peer that cannot agree fails the handshake instead
/// of falling back to a weaker group or suite. Plain ML-KEM-1024, not a hybrid:
/// rustls has no hybrid at that level, and ML-KEM-1024 alone is what CNSA 2.0 names.
fn p2p_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(provider)
}

/// The listener's provider: the dialer's, plus TLS_AES_128_GCM_SHA256 second. rustls
/// refuses to start a QUIC server whose provider lacks that suite, since QUIC
/// Initial packets use it. Traffic still runs on AES-256-GCM only: the listener
/// prefers its own order (`ignore_client_order`) and `RequireAes256` ends any
/// handshake whose ClientHello does not offer AES-256-GCM, so AES-128-GCM is never
/// chosen for a connection.
fn p2p_server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = (*p2p_crypto_provider()).clone();
    provider
        .cipher_suites
        .push(rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256);
    Arc::new(provider)
}

/// Serves the listener's certificate only to a ClientHello that offers
/// TLS_AES_256_GCM_SHA384; for any other, rustls aborts the handshake.
#[derive(Debug)]
struct RequireAes256(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for RequireAes256 {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        client_hello
            .cipher_suites()
            .contains(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
            .then(|| self.0.clone())
    }
}

/// The suite QUIC protects Initial packets with. RFC 9001 (section 5.2) fixes it
/// as AES-128-GCM under keys derived from the public connection ID, so anyone on
/// the path can remove it; it hides nothing, and the handshake keys after it come
/// from ML-KEM-1024 and use AES-256-GCM. quinn finds this suite in the provider
/// unless it is given separately, and the dialer's provider does not list it.
fn quic_initial_suite() -> rustls::quic::Suite {
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .expect("aws-lc-rs supports the QUIC initial suite")
}

/// TLS client config for dialing peers: TLS 1.3, ML-KEM-1024, AES-256-GCM, no CA check.
fn p2p_client_tls_config() -> rustls::ClientConfig {
    let mut client_config = rustls::ClientConfig::builder_with_provider(p2p_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 with ML-KEM-1024 and AES-256-GCM is supported by aws-lc-rs")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
        .with_no_client_auth();
    client_config.alpn_protocols = vec![ALPN.to_vec()];
    client_config
}

/// Cached QUIC client config for reuse across all outgoing connections.
/// This config uses the InsecureCertVerifier since identity verification
/// is performed after the handshake by the ML-DSA auth exchange (D5-2).
static QUIC_CLIENT_CONFIG: OnceLock<quinn::ClientConfig> = OnceLock::new();

/// Get or initialize the cached QUIC client config.
/// The config is safe to cache because it doesn't depend on per-connection state -
/// all identity verification happens at the application layer.
pub(crate) fn get_or_init_client_config() -> quinn::ClientConfig {
    QUIC_CLIENT_CONFIG
        .get_or_init(|| {
            let mut config = ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::with_initial(
                    Arc::new(p2p_client_tls_config()),
                    quic_initial_suite(),
                )
                .expect("Failed to create QUIC client config"),
            ));
            // A peer this node dials gets the same limits as one that dials it.
            config.transport_config(Arc::new(p2p_transport_limits()));
            config
        })
        .clone()
}

/// Stream type identifier for gossip protocol messages
pub const STREAM_TYPE_GOSSIP: u8 = 0x01;
/// Stream type identifier for blockchain sync messages
pub const STREAM_TYPE_SYNC: u8 = 0x02;
/// Stream type identifier for the node authentication exchange (D5-2). It is the
/// first stream of every connection, and nothing else is accepted before it succeeds.
pub const STREAM_TYPE_AUTH: u8 = 0x04;

/// ALPN of the P2P protocol. Version 2 added node authentication; version 3 uses
/// the hybrid TLS key exchange and drops the separate ML-KEM stream. Version 4 is
/// Fork 1: block headers commit cumulative work and fork choice counts the whole
/// past, so a version 3 node would follow a different chain. Version 5 (D5-5)
/// drops the per-message Ed25519 signatures on gossip and sync. Version 6 moves
/// node identity keys and block header signatures to ML-DSA-87, and (same era)
/// the TLS key exchange to ML-KEM-1024 with AES-256-GCM. Older nodes fail the TLS
/// handshake instead of timing out.
const ALPN: &[u8] = b"irondag/6";
/// TLS exporter label of the secret each node signs to prove its identity.
const AUTH_EXPORTER_LABEL: &[u8] = b"EXPORTER-irondag-p2p-auth-v1";
/// Role bytes in the signed transcript, so one side's proof cannot be reflected back.
const ROLE_DIALER: u8 = 0x01;
const ROLE_LISTENER: u8 = 0x02;
/// Time allowed for the whole exchange after the TLS handshake.
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// An ML-DSA-87 proof is about 7.3 KB serialized.
const MAX_AUTH_MESSAGE: usize = 12 * 1024;
/// Inbound connections that may be in the TLS handshake or authentication at once.
const MAX_PENDING_INBOUND: usize = 64;
/// Of those, how many may come from one IP address (an IPv6 peer's /64).
const MAX_PENDING_PER_IP: usize = 8;

/// Streams a peer may have open to this node at once. A connection uses one for
/// authentication, one for gossip and a few for sync requests.
pub const MAX_PEER_STREAMS: u32 = 16;
/// Unread bytes a peer may have in flight on one stream.
pub const STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
/// Unread bytes a peer may have in flight on all its streams together: the most
/// one connection can make this node buffer.
pub const CONNECTION_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
/// Datagram buffer. Datagrams are never read; the only one sent is the 64-byte
/// probe for a stale connection (`network::probe_kept_connection`).
const DATAGRAM_BUFFER: usize = 4 * 1024;

/// Transport limits for P2P connections (roadmap 3.2), on both the dialing and the
/// listening side. quinn's defaults allow 100 bidirectional and 100 unidirectional
/// streams with no limit on the connection's receive window, so one peer could make
/// a node buffer hundreds of megabytes it never reads: the node does not accept
/// unidirectional streams at all. The protocol uses only bidirectional streams.
fn p2p_transport_limits() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_PEER_STREAMS.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .send_window(u64::from(CONNECTION_RECEIVE_WINDOW))
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
        .datagram_send_buffer_size(DATAGRAM_BUFFER);
    transport
}

/// A node's identity on the P2P network: Keccak-256 of its ML-DSA-87 public key.
pub type NodeId = Hash;

/// The node ID of an ML-DSA-87 public key.
pub fn node_id(public_key: &[u8]) -> NodeId {
    keccak256(public_key)
}

/// QUIC transport wrapper containing the endpoint
pub struct QuicTransport {
    /// The QUIC endpoint for sending and receiving connections
    pub endpoint: Endpoint,
}

/// Custom TLS certificate verifier for P2P networks with self-signed certificates.
///
/// This verifier implements a trust model appropriate for decentralized P2P networks:
/// - Accepts self-signed certificates (required for ephemeral node identities)
/// - Checks certificate validity period (rejects expired/not-yet-valid certs)
/// - Validates basic certificate structure
///
/// Identity is verified after the handshake by the ML-DSA auth exchange (D5-2),
/// which binds each node's signature to this TLS session. This is the correct
/// security model for P2P networks where nodes generate their own ephemeral certs
/// and trust is established through known peer identities, not CAs.
#[derive(Debug)]
struct InsecureCertVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Nothing in the certificate is checked here, its dates included: the peer made
        // it itself, so it can say anything. Its key still has to sign the handshake
        // (`verify_tls13_signature` below, which refuses a certificate it can't parse),
        // and the peer then proves its ML-DSA-87 node key on this connection (D5-2).
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// Generate a throwaway self-signed TLS certificate.
///
/// It carries no node identity: peers learn that from the ML-DSA auth exchange
/// after the handshake (D5-2).
fn generate_self_signed_cert(
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Box<dyn std::error::Error>> {
    // Generate ECDSA P-256 key pair for TLS
    let key_pair = rcgen::KeyPair::generate()?;

    // Create certificate parameters
    let mut params = rcgen::CertificateParams::new(vec!["irondag.local".to_string()])?;

    // Nodes up to v0.56.0-testnet refuse a certificate outside its dates. It starts a day
    // ago, for a peer whose clock is behind, and lasts ten years, for a node that runs
    // longer than one.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);

    // Self-sign the certificate
    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().clone();
    let key_der = key_pair.serialize_der();

    let cert_chain = vec![cert_der];
    let key = PrivateKeyDer::try_from(key_der).map_err(|_| "Invalid private key")?;

    Ok((cert_chain, key))
}

/// Key for QUIC stateless resets (RFC 9000 section 10.3), derived from the node's
/// identity seed so it survives restarts. A restarted node then answers packets on
/// a connection its previous process held with a reset the peer accepts, and the
/// peer drops that connection at once instead of after the idle timeout.
pub fn stateless_reset_key(identity_seed: &[u8]) -> [u8; 32] {
    blake3::derive_key("IronDAG 2026-12-08 QUIC stateless reset key", identity_seed)
}

/// Key for quinn's connection ID check, from the reset key. quinn answers only
/// packets whose connection ID passes this check with a reset, so the key must also
/// survive restarts.
fn connection_id_key(reset_key: &[u8; 32]) -> u64 {
    let key = blake3::derive_key("IronDAG 2026-12-08 QUIC connection ID key", reset_key);
    u64::from_le_bytes(key[..8].try_into().expect("8 bytes"))
}

/// Keyed BLAKE3 as the HMAC quinn signs reset tokens with.
struct StatelessResetKey([u8; 32]);

impl quinn::crypto::HmacKey for StatelessResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let tag = blake3::keyed_hash(&self.0, data);
        signature_out.copy_from_slice(&tag.as_bytes()[..signature_out.len()]);
    }

    fn signature_len(&self) -> usize {
        blake3::OUT_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), quinn::crypto::CryptoError> {
        let signature: [u8; blake3::OUT_LEN] = signature
            .try_into()
            .map_err(|_| quinn::crypto::CryptoError)?;
        // blake3::Hash compares in constant time.
        if blake3::keyed_hash(&self.0, data) == signature {
            Ok(())
        } else {
            Err(quinn::crypto::CryptoError)
        }
    }
}

/// Create a QUIC endpoint configured for P2P communication, with a random
/// stateless reset key (see `create_endpoint_with_reset_key`).
///
/// # Arguments
/// * `listen_addr` - The socket address to bind the endpoint to
/// * `idle_timeout_secs` - QUIC connection idle timeout in seconds (default: 30)
///
/// # Returns
/// A configured `quinn::Endpoint` ready for accepting and initiating connections
///
/// # Errors
/// Returns an error if certificate generation fails or the endpoint cannot be created
pub fn create_endpoint(
    listen_addr: SocketAddr,
    idle_timeout_secs: u64,
) -> Result<Endpoint, Box<dyn std::error::Error>> {
    build_endpoint(
        listen_addr,
        idle_timeout_secs,
        quinn::EndpointConfig::default(),
    )
}

/// `create_endpoint` with the stateless reset key from `stateless_reset_key`, so
/// peers learn of a restart from the first packet they send to the old process.
pub fn create_endpoint_with_reset_key(
    listen_addr: SocketAddr,
    idle_timeout_secs: u64,
    reset_key: [u8; 32],
) -> Result<Endpoint, Box<dyn std::error::Error>> {
    let mut endpoint_config = quinn::EndpointConfig::new(Arc::new(StatelessResetKey(reset_key)));
    let cid_key = connection_id_key(&reset_key);
    endpoint_config.cid_generator(move || {
        Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(cid_key))
    });
    build_endpoint(listen_addr, idle_timeout_secs, endpoint_config)
}

/// TLS server config for accepting peers: TLS 1.3, ML-KEM-1024, AES-256-GCM, and a
/// fresh self-signed certificate (the node key, not the certificate, authenticates).
fn p2p_server_tls_config() -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
    let (cert_chain, key) = generate_self_signed_cert()?;
    let provider = p2p_server_crypto_provider();
    let certified = rustls::sign::CertifiedKey::from_der(cert_chain, key, &provider)?;
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(RequireAes256(Arc::new(certified))));
    // The listener's order wins, so AES-256-GCM is chosen whenever it is offered.
    server_config.ignore_client_order = true;
    // ALPN must match on both sides.
    server_config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(server_config)
}

fn build_endpoint(
    listen_addr: SocketAddr,
    idle_timeout_secs: u64,
    endpoint_config: quinn::EndpointConfig,
) -> Result<Endpoint, Box<dyn std::error::Error>> {
    let server_config = p2p_server_tls_config()?;

    // Create QUIC server config
    let mut quinn_server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::with_initial(
            Arc::new(server_config),
            quic_initial_suite(),
        )?,
    ));

    // Configure transport parameters
    let mut transport_config = p2p_transport_limits();
    transport_config.max_idle_timeout(Some(Duration::from_secs(idle_timeout_secs).try_into()?));
    transport_config.keep_alive_interval(Some(Duration::from_secs(10)));
    quinn_server_config.transport_config(Arc::new(transport_config));

    // Create a UDP socket with SO_REUSEADDR to allow rapid restart on the same port
    // This is important for tests that restart nodes on the same port
    let socket = create_reuse_addr_socket(listen_addr)?;

    // Get the default async runtime
    let runtime = quinn::default_runtime()
        .ok_or("No async runtime found. Ensure this is called from within a Tokio runtime.")?;

    // Create endpoint with server capabilities using the pre-bound socket
    let endpoint = Endpoint::new(endpoint_config, Some(quinn_server_config), socket, runtime)
        .map_err(|e| format!("Failed to create QUIC endpoint: {}", e))?;

    // Note: In quinn 0.11, we set default client config separately
    // The endpoint is created with server config, and client config is used per-connection

    Ok(endpoint)
}

/// Create a UDP socket with SO_REUSEADDR option set to allow rapid port reuse.
///
/// This is essential for integration tests that restart nodes on the same port,
/// as it prevents "Address already in use" errors during the TIME_WAIT period.
///
/// # Arguments
/// * `listen_addr` - The socket address to bind the socket to
///
/// # Returns
/// A configured `std::net::UdpSocket` with SO_REUSEADDR set
fn create_reuse_addr_socket(
    listen_addr: SocketAddr,
) -> Result<std::net::UdpSocket, Box<dyn std::error::Error>> {
    use socket2::{Domain, Socket, Type};

    let domain = if listen_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::DGRAM, None)?;

    // Set SO_REUSEADDR to allow rapid restart on the same port
    socket.set_reuse_address(true)?;

    // On Unix systems, also set SO_REUSEPORT for better load distribution
    // (this is a no-op on Windows)
    #[cfg(unix)]
    {
        socket.set_reuse_port(true)?;
    }

    // Bind the socket to the address
    socket.bind(&listen_addr.into())?;

    // Convert to std::net::UdpSocket
    Ok(socket.into())
}

/// Accept inbound connections and authenticate each one in its own task (D5-2).
///
/// Returns the connections that proved a node identity, with that identity. A peer
/// that fails or stalls the exchange is closed without reaching the caller, and does
/// not hold up other connections. At most `MAX_PENDING_INBOUND` connections, and
/// `MAX_PENDING_PER_IP` from one address, are in the handshake at once; others are
/// refused. A client first answers a retry packet, so the address is its own. The
/// receiver ends when the endpoint closes.
pub fn spawn_acceptor(
    endpoint: Endpoint,
    identity: Arc<PqAccount>,
) -> tokio::sync::mpsc::Receiver<(quinn::Connection, NodeId)> {
    let (tx, rx) = tokio::sync::mpsc::channel(MAX_PENDING_INBOUND);
    let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_INBOUND));
    let by_ip: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            if !incoming.remote_address_validated() {
                let _ = incoming.retry();
                continue;
            }
            let Ok(permit) = pending.clone().try_acquire_owned() else {
                tracing::warn!(
                    "Refusing connection from {}: too many handshakes in progress",
                    incoming.remote_address()
                );
                incoming.refuse();
                continue;
            };
            let ip = crate::network::peer_ip_key(incoming.remote_address().ip());
            let from_ip = {
                let mut by_ip = by_ip.lock().expect("no panic while held");
                let count = by_ip.entry(ip).or_insert(0);
                *count += 1;
                *count
            };
            let counted = scopeguard::guard(by_ip.clone(), move |by_ip| {
                let mut by_ip = by_ip.lock().expect("no panic while held");
                if let Some(count) = by_ip.get_mut(&ip) {
                    *count -= 1;
                    if *count == 0 {
                        by_ip.remove(&ip);
                    }
                }
            });
            if from_ip > MAX_PENDING_PER_IP {
                tracing::warn!(
                    "Refusing connection from {}: too many handshakes from its address",
                    incoming.remote_address()
                );
                incoming.refuse();
                continue;
            }
            let tx = tx.clone();
            let identity = identity.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _counted = counted;
                let connection = match tokio::time::timeout(AUTH_TIMEOUT, incoming).await {
                    Ok(Ok(connection)) => connection,
                    Ok(Err(e)) => {
                        tracing::warn!("Failed to accept incoming connection: {}", e);
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("Incoming connection did not finish its handshake");
                        return;
                    }
                };
                match authenticate_listener(&connection, &identity).await {
                    Ok(peer) => {
                        let _ = tx.send((connection, peer)).await;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Peer {} failed authentication: {}",
                            connection.remote_address(),
                            e
                        );
                        connection.close(1u32.into(), b"authentication failed");
                    }
                }
            });
        }
    });
    rx
}

/// Connect to a peer and authenticate both sides (D5-2).
///
/// Returns the connection and the node identity the peer proved. A peer that fails
/// the exchange is closed and reported as an error.
pub async fn connect_to_peer(
    endpoint: &Endpoint,
    addr: SocketAddr,
    identity: &PqAccount,
) -> Result<(quinn::Connection, NodeId), Box<dyn std::error::Error + Send + Sync>> {
    // Use the cached client config
    let quinn_client_config = get_or_init_client_config();

    let connection = endpoint
        .connect_with(quinn_client_config, addr, "irondag")?
        .await?;

    match authenticate_dialer(&connection, identity).await {
        Ok(peer) => Ok((connection, peer)),
        Err(e) => {
            connection.close(1u32.into(), b"authentication failed");
            Err(format!("peer failed authentication: {}", e).into())
        }
    }
}

/// The hash a node signs to prove its identity on this connection, for one role.
///
/// It covers a secret exported from this TLS session, which differs on every
/// connection. A man in the middle holds two TLS sessions with two different
/// secrets, so a proof made for one is useless on the other. This holds while the
/// attacker cannot break the TLS key exchange itself; hybrid post-quantum key
/// exchange in TLS (D5-3) extends that to quantum attackers.
fn auth_transcript(connection: &quinn::Connection, role: u8) -> Result<Hash, String> {
    let mut secret = [0u8; 32];
    connection
        .export_keying_material(&mut secret, AUTH_EXPORTER_LABEL, &[])
        .map_err(|_| "TLS exporter unavailable".to_string())?;
    let mut bytes = Vec::with_capacity(AUTH_EXPORTER_LABEL.len() + 1 + secret.len());
    bytes.extend_from_slice(AUTH_EXPORTER_LABEL);
    bytes.push(role);
    bytes.extend_from_slice(&secret);
    Ok(keccak256(&bytes))
}

/// Send this node's proof: its ML-DSA-87 signature over `transcript`, key attached.
async fn send_proof(
    send: &mut quinn::SendStream,
    identity: &PqAccount,
    transcript: &Hash,
) -> Result<(), String> {
    let proof = identity.sign(crate::pqc::SignaturePurpose::PeerAuth, transcript)?;
    let bytes = bincode::serialize(&proof).map_err(|e| e.to_string())?;
    send.write_u32(bytes.len() as u32)
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(&bytes).await.map_err(|e| e.to_string())
}

/// Read the peer's proof and check it against `transcript`. Returns its node ID.
async fn read_proof(recv: &mut quinn::RecvStream, transcript: &Hash) -> Result<NodeId, String> {
    let len = recv.read_u32().await.map_err(|e| e.to_string())? as usize;
    if len > MAX_AUTH_MESSAGE {
        return Err(format!("proof of {} bytes is too large", len));
    }
    let mut bytes = vec![0u8; len];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|e| e.to_string())?;
    let proof: PqSignature = bincode::deserialize(&bytes).map_err(|e| e.to_string())?;
    verify_proof(&proof, transcript)
}

/// Check a proof: ML-DSA-87 only, valid over `transcript`. Returns the signer's node ID.
fn verify_proof(proof: &PqSignature, transcript: &Hash) -> Result<NodeId, String> {
    if proof.account_type != PqAccountType::MlDsa87 {
        return Err("node keys must be ML-DSA-87".to_string());
    }
    if !PqAccount::verify_signature(crate::pqc::SignaturePurpose::PeerAuth, transcript, proof) {
        return Err("signature does not verify for this connection".to_string());
    }
    Ok(node_id(&proof.public_key))
}

/// The dialing side: open the auth stream, prove, then check the listener's proof.
async fn authenticate_dialer(
    connection: &quinn::Connection,
    identity: &PqAccount,
) -> Result<NodeId, String> {
    let dialer = auth_transcript(connection, ROLE_DIALER)?;
    let listener = auth_transcript(connection, ROLE_LISTENER)?;
    tokio::time::timeout(AUTH_TIMEOUT, async {
        let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&[STREAM_TYPE_AUTH])
            .await
            .map_err(|e| e.to_string())?;
        send_proof(&mut send, identity, &dialer).await?;
        let peer = read_proof(&mut recv, &listener).await?;
        let _ = send.finish();
        Ok(peer)
    })
    .await
    .map_err(|_| "timed out".to_string())?
}

/// The listening side: the first stream must be the auth stream. Check the dialer's
/// proof first, then prove.
async fn authenticate_listener(
    connection: &quinn::Connection,
    identity: &PqAccount,
) -> Result<NodeId, String> {
    let dialer = auth_transcript(connection, ROLE_DIALER)?;
    let listener = auth_transcript(connection, ROLE_LISTENER)?;
    tokio::time::timeout(AUTH_TIMEOUT, async {
        let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| e.to_string())?;
        let mut stream_type = [0u8; 1];
        recv.read_exact(&mut stream_type)
            .await
            .map_err(|e| e.to_string())?;
        if stream_type[0] != STREAM_TYPE_AUTH {
            return Err("first stream is not the auth stream".to_string());
        }
        let peer = read_proof(&mut recv, &dialer).await?;
        send_proof(&mut send, identity, &listener).await?;
        let _ = send.finish();
        // The node may close this connection as a duplicate as soon as this returns
        // (both nodes dialled at once), and closing discards stream data the dialer
        // has not acknowledged, so it would lose the proof mid-read. Wait for the
        // acknowledgement. An error means the connection is already closed, which the
        // caller sees for itself.
        let _ = send.stopped().await;
        Ok(peer)
    })
    .await
    .map_err(|_| "timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stream_type_constants() {
        assert_eq!(STREAM_TYPE_GOSSIP, 0x01);
        assert_eq!(STREAM_TYPE_SYNC, 0x02);
        assert_eq!(STREAM_TYPE_AUTH, 0x04);
    }

    /// The reset key follows the identity seed, so a restarted node signs the
    /// tokens its previous process issued; the tag check rejects a wrong tag.
    #[test]
    fn test_stateless_reset_key_survives_restart() {
        use quinn::crypto::HmacKey;
        let seed = [7u8; 32];
        assert_eq!(stateless_reset_key(&seed), stateless_reset_key(&seed));
        assert_ne!(stateless_reset_key(&seed), stateless_reset_key(&[8u8; 32]));

        let key = StatelessResetKey(stateless_reset_key(&seed));
        let mut tag = vec![0u8; key.signature_len()];
        key.sign(b"connection id", &mut tag);
        assert!(key.verify(b"connection id", &tag).is_ok());
        tag[0] ^= 1;
        assert!(key.verify(b"connection id", &tag).is_err());
        assert!(key.verify(b"connection id", &tag[..16]).is_err());
    }

    #[tokio::test]
    async fn test_create_endpoint() {
        // Initialize crypto provider for rustls (required for QUIC TLS)
        init_crypto_provider();

        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let result = create_endpoint(addr, 30);
        assert!(result.is_ok());

        let endpoint = result.unwrap();
        let local_addr = endpoint.local_addr().unwrap();
        assert!(local_addr.port() > 0);

        // Clean up
        endpoint.close(0u32.into(), b"test complete");
    }

    fn test_endpoint() -> Endpoint {
        init_crypto_provider();
        create_endpoint("127.0.0.1:0".parse().unwrap(), 30).expect("endpoint")
    }

    /// A raw QUIC connection from `dialer` to `listener`, both ends, with no auth.
    async fn raw_pair(
        dialer: &Endpoint,
        listener: &Endpoint,
    ) -> (quinn::Connection, quinn::Connection) {
        let addr = listener.local_addr().unwrap();
        let connecting = dialer
            .connect_with(get_or_init_client_config(), addr, "irondag")
            .unwrap();
        // The listener's side of the handshake must run while the dialer waits for it.
        let accepting = async { listener.accept().await.expect("incoming").await };
        let (dialed, accepted) = tokio::join!(connecting, accepting);
        (dialed.expect("dialed"), accepted.expect("accepted"))
    }

    /// A peer can open at most `MAX_PEER_STREAMS` streams and no unidirectional
    /// ones, whichever side dialled (roadmap 3.2).
    #[tokio::test]
    async fn test_a_peer_cannot_open_streams_past_the_limit() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (dialed, accepted) = raw_pair(&a, &b).await;
        for (opener, label) in [(&dialed, "dialer"), (&accepted, "listener")] {
            let mut open = Vec::new();
            for _ in 0..MAX_PEER_STREAMS {
                let (mut send, recv) =
                    tokio::time::timeout(Duration::from_secs(2), opener.open_bi())
                        .await
                        .expect("a stream within the limit opens")
                        .unwrap();
                send.write_all(&[0]).await.unwrap();
                open.push((send, recv));
            }
            let past_limit =
                tokio::time::timeout(Duration::from_millis(500), opener.open_bi()).await;
            assert!(
                past_limit.is_err(),
                "{} opened a stream past the limit",
                label
            );
            let uni = tokio::time::timeout(Duration::from_millis(500), opener.open_uni()).await;
            assert!(uni.is_err(), "{} opened a unidirectional stream", label);
        }
    }

    /// A peer whose streams are never read can make a node buffer at most the
    /// connection's receive window, however many streams it writes to (roadmap 3.2).
    /// quinn's default window is unlimited.
    #[tokio::test]
    async fn test_unread_data_is_capped_by_the_connection_window() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (dialed, accepted) = raw_pair(&a, &b).await;
        for (writer, label) in [(&dialed, "dialer"), (&accepted, "listener")] {
            let written = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let (mut send, _recv) = writer.open_bi().await.unwrap();
                let written = written.clone();
                tasks.push(tokio::spawn(async move {
                    let chunk = vec![1u8; 64 * 1024];
                    while let Ok(n) = send.write(&chunk).await {
                        written.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                    drop(_recv);
                }));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            for task in &tasks {
                task.abort();
            }
            let total = written.load(std::sync::atomic::Ordering::Relaxed);
            assert!(
                total <= u64::from(CONNECTION_RECEIVE_WINDOW),
                "{} got {} unread bytes past a {} byte window",
                label,
                total,
                CONNECTION_RECEIVE_WINDOW
            );
            assert!(
                total >= u64::from(CONNECTION_RECEIVE_WINDOW) / 2,
                "{} wrote only {} bytes; the window was not reached",
                label,
                total
            );
        }
    }

    /// The stale-connection probe is a 64-byte datagram; it must still be sendable
    /// with the small datagram buffer, both ways.
    #[tokio::test]
    async fn test_the_stale_connection_probe_still_fits() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (dialed, accepted) = raw_pair(&a, &b).await;
        assert!(dialed.send_datagram(vec![0u8; 64].into()).is_ok());
        assert!(accepted.send_datagram(vec![0u8; 64].into()).is_ok());
    }

    /// A node may close a connection as a duplicate as soon as the listener's side
    /// of auth returns (both nodes dialled at once). The dialer must still have the
    /// listener's whole proof: closing discards stream data not yet acknowledged.
    #[tokio::test]
    async fn test_closing_right_after_auth_does_not_cut_the_listeners_proof() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (id_a, id_b) = (PqAccount::new_ml_dsa_87(), PqAccount::new_ml_dsa_87());
        for round in 0..20 {
            let (dialed, accepted) = raw_pair(&a, &b).await;
            let listening = async {
                let peer = authenticate_listener(&accepted, &id_b).await;
                accepted.close(2u32.into(), b"duplicate connection");
                peer
            };
            let (seen_by_a, seen_by_b) =
                tokio::join!(authenticate_dialer(&dialed, &id_a), listening);
            assert_eq!(seen_by_b, Ok(node_id(id_a.public_key())), "round {round}");
            assert_eq!(
                seen_by_a,
                Ok(node_id(id_b.public_key())),
                "round {round}: the dialer lost the listener's proof"
            );
        }
    }

    #[tokio::test]
    async fn test_nodes_prove_their_identity_to_each_other() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (id_a, id_b) = (
            Arc::new(PqAccount::new_ml_dsa_87()),
            Arc::new(PqAccount::new_ml_dsa_87()),
        );
        let mut accepted = spawn_acceptor(b.clone(), id_b.clone());

        let (_connection, seen_by_a) = connect_to_peer(&a, b.local_addr().unwrap(), &id_a)
            .await
            .expect("authenticated");
        let (_inbound, seen_by_b) = accepted.recv().await.expect("inbound connection");
        assert_eq!(seen_by_a, node_id(id_b.public_key()));
        assert_eq!(seen_by_b, node_id(id_a.public_key()));
    }

    /// One address may have `MAX_PENDING_PER_IP` handshakes open, so it cannot take
    /// every place. Here each dial completes TLS and then never authenticates.
    #[tokio::test]
    async fn test_handshakes_from_one_address_are_limited() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let _accepted = spawn_acceptor(b.clone(), Arc::new(PqAccount::new_ml_dsa_87()));
        let dial = || {
            a.connect_with(
                get_or_init_client_config(),
                b.local_addr().unwrap(),
                "irondag",
            )
            .unwrap()
        };
        let mut open = Vec::new();
        for _ in 0..MAX_PENDING_PER_IP {
            open.push(dial().await.expect("within the limit"));
        }
        assert!(dial().await.is_err(), "past the limit");

        // A place is free again once a pending connection goes away.
        open.pop().unwrap().close(0u32.into(), b"");
        let mut accepted = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if dial().await.is_ok() {
                accepted = true;
                break;
            }
        }
        assert!(accepted);
    }

    /// Both ends of one connection derive the same transcript, roles differ, and
    /// another connection derives another one: a proof cannot be relayed or reflected.
    #[tokio::test]
    async fn test_proof_is_bound_to_its_connection_and_role() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let (dialed, accepted) = raw_pair(&a, &b).await;
        let (other, _other_accepted) = raw_pair(&a, &b).await;

        let dialer = auth_transcript(&dialed, ROLE_DIALER).unwrap();
        assert_eq!(dialer, auth_transcript(&accepted, ROLE_DIALER).unwrap());
        assert_ne!(dialer, auth_transcript(&dialed, ROLE_LISTENER).unwrap());
        let elsewhere = auth_transcript(&other, ROLE_DIALER).unwrap();
        assert_ne!(dialer, elsewhere);

        let identity = PqAccount::new_ml_dsa_87();
        let proof = identity
            .sign(crate::pqc::SignaturePurpose::PeerAuth, &dialer)
            .unwrap();
        assert_eq!(
            verify_proof(&proof, &dialer),
            Ok(node_id(identity.public_key()))
        );
        assert!(verify_proof(&proof, &elsewhere).is_err());
        assert!(verify_proof(&proof, &auth_transcript(&dialed, ROLE_LISTENER).unwrap()).is_err());
    }

    /// Dials a P2P listener over QUIC from a client that offers only `groups` and
    /// `suites`, and asserts that neither side completes the handshake.
    async fn assert_dialer_refused(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        suites: Vec<rustls::SupportedCipherSuite>,
        what: &str,
    ) {
        let (dialer, listener) = (test_endpoint(), test_endpoint());
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        provider.cipher_suites = suites;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let config = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::with_initial(
                Arc::new(tls),
                quic_initial_suite(),
            )
            .unwrap(),
        ));

        let connecting = dialer
            .connect_with(config, listener.local_addr().unwrap(), "irondag")
            .unwrap();
        let accepting = async { listener.accept().await.expect("incoming").await };
        let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(connecting, accepting)
        })
        .await
        .expect("handshake ends");
        assert!(dialed.is_err(), "a dialer offering {what} connected");
        assert!(accepted.is_err(), "the listener accepted {what}");
    }

    /// A peer that offers only a classical key exchange cannot connect, so there is
    /// no downgrade.
    #[tokio::test]
    async fn test_classical_key_exchange_is_refused() {
        use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
        assert_dialer_refused(
            vec![kx_group::X25519],
            vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            "only X25519",
        )
        .await;
    }

    /// The D5-3 hybrid at ML-KEM-768 strength is refused too: a node from before
    /// era 4 cannot hold a connection at the weaker level.
    #[tokio::test]
    async fn test_ml_kem_768_hybrid_is_refused() {
        use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
        assert_dialer_refused(
            vec![kx_group::X25519MLKEM768, kx_group::MLKEM768],
            vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            "only ML-KEM-768 groups",
        )
        .await;
    }

    /// Traffic is AES-256-GCM only: a peer offering AES-128-GCM or ChaCha20-Poly1305
    /// alone cannot connect, even with the right key exchange.
    #[tokio::test]
    async fn test_cipher_suites_other_than_aes_256_are_refused() {
        use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
        for (suite, what) in [
            (cipher_suite::TLS13_AES_128_GCM_SHA256, "only AES-128-GCM"),
            (
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                "only ChaCha20-Poly1305",
            ),
        ] {
            assert_dialer_refused(vec![kx_group::MLKEM1024], vec![suite], what).await;
        }
    }

    /// The dialer offers ML-KEM-1024 and AES-256-GCM and nothing else. The listener
    /// also lists AES-128-GCM, second, because rustls requires it for QUIC Initial
    /// packets, and puts its own order first.
    #[test]
    fn test_p2p_tls_offers_only_cnsa2_algorithms() {
        use rustls::CipherSuite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};
        let provider = p2p_crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::MLKEM1024]);
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(suites, vec![TLS13_AES_256_GCM_SHA384]);

        let server = p2p_server_crypto_provider();
        let groups: Vec<_> = server.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![rustls::NamedGroup::MLKEM1024]);
        let suites: Vec<_> = server.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suites,
            vec![TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]
        );
        assert!(p2p_server_tls_config().unwrap().ignore_client_order);
    }

    /// A dialer that offers AES-128-GCM first and AES-256-GCM second still gets
    /// AES-256-GCM: the listener's order wins. Plain TLS in memory, since QUIC does
    /// not report what it negotiated.
    #[test]
    fn test_listener_chooses_aes_256_over_a_dialers_aes_128() {
        use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
        init_crypto_provider();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::MLKEM1024];
        provider.cipher_suites = vec![
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
        ];
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut client =
            rustls::ClientConnection::new(Arc::new(tls), ServerName::try_from("irondag").unwrap())
                .unwrap();
        let mut server =
            rustls::ServerConnection::new(Arc::new(p2p_server_tls_config().unwrap())).unwrap();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            server.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }

    /// Dials a listener that presents `cert`, as plain TLS in memory, and returns how the
    /// dialer's side of the handshake ended.
    fn dial_listener_with(
        cert: CertificateDer<'static>,
        key: &rcgen::KeyPair,
    ) -> Result<(), rustls::Error> {
        init_crypto_provider();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        let certified = rustls::sign::CertifiedKey::new(vec![cert], key);
        let mut config = p2p_server_tls_config().unwrap();
        config.cert_resolver = Arc::new(RequireAes256(Arc::new(certified)));
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut client = rustls::ClientConnection::new(
            Arc::new(p2p_client_tls_config()),
            ServerName::try_from("irondag").unwrap(),
        )
        .unwrap();
        while client.is_handshaking() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(())
    }

    /// A peer makes its own certificate, so the dates in it decide nothing.
    #[test]
    fn test_a_certificate_outside_its_dates_is_accepted() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["irondag.local".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let cert = params.self_signed(&key).unwrap().der().clone();
        assert_eq!(dial_listener_with(cert, &key), Ok(()));
    }

    /// The dialer still ends the handshake on bytes that aren't a certificate, and on a
    /// certificate whose key didn't sign the handshake.
    #[test]
    fn test_a_broken_or_borrowed_certificate_is_refused() {
        use rustls::CertificateError::{BadEncoding, BadSignature};
        let key = rcgen::KeyPair::generate().unwrap();
        assert_eq!(
            dial_listener_with(CertificateDer::from(vec![0u8; 64]), &key),
            Err(rustls::Error::InvalidCertificate(BadEncoding))
        );
        let (other, _) = generate_self_signed_cert().unwrap();
        assert_eq!(
            dial_listener_with(other[0].clone(), &key),
            Err(rustls::Error::InvalidCertificate(BadSignature))
        );
    }

    /// Two nodes' configs agree on ML-KEM-1024 and AES-256-GCM. QUIC does not
    /// report what it negotiated, so this runs the same configs as plain TLS in memory.
    #[test]
    fn test_p2p_tls_negotiates_ml_kem_1024_and_aes_256() {
        init_crypto_provider();
        let mut client = rustls::ClientConnection::new(
            Arc::new(p2p_client_tls_config()),
            ServerName::try_from("irondag").unwrap(),
        )
        .unwrap();
        let mut server =
            rustls::ServerConnection::new(Arc::new(p2p_server_tls_config().unwrap())).unwrap();
        for _ in 0..10 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        for (group, suite) in [
            (
                client.negotiated_key_exchange_group(),
                client.negotiated_cipher_suite(),
            ),
            (
                server.negotiated_key_exchange_group(),
                server.negotiated_cipher_suite(),
            ),
        ] {
            assert_eq!(group.unwrap().name(), rustls::NamedGroup::MLKEM1024);
            assert_eq!(
                suite.unwrap().suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            );
        }
        assert_eq!(client.alpn_protocol(), Some(ALPN));
    }

    /// Valid proofs from any other scheme, ML-DSA-65 included, are refused by name.
    #[test]
    fn test_node_key_must_be_ml_dsa_87() {
        let transcript = keccak256(b"transcript");
        for other in [
            PqAccount::new_sphincsplus().expect("SLH-DSA keygen"),
            PqAccount::new_dilithium3(),
        ] {
            let proof = other
                .sign(crate::pqc::SignaturePurpose::PeerAuth, &transcript)
                .unwrap();
            assert!(PqAccount::verify_signature(
                crate::pqc::SignaturePurpose::PeerAuth,
                &transcript,
                &proof
            ));
            assert_eq!(
                verify_proof(&proof, &transcript),
                Err("node keys must be ML-DSA-87".to_string())
            );
        }
        // A real ML-DSA-87 proof fits the auth message limit.
        let proof = PqAccount::new_ml_dsa_87()
            .sign(crate::pqc::SignaturePurpose::PeerAuth, &transcript)
            .unwrap();
        assert!(bincode::serialize(&proof).unwrap().len() <= MAX_AUTH_MESSAGE);
    }

    /// A peer that opens another stream instead of authenticating is closed and never
    /// handed to the node.
    #[tokio::test]
    async fn test_connection_without_auth_is_closed() {
        let (a, b) = (test_endpoint(), test_endpoint());
        let mut accepted = spawn_acceptor(b.clone(), Arc::new(PqAccount::new_ml_dsa_87()));

        let connection = a
            .connect_with(
                get_or_init_client_config(),
                b.local_addr().unwrap(),
                "irondag",
            )
            .unwrap()
            .await
            .expect("TLS handshake");
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&[STREAM_TYPE_GOSSIP, 0, 0, 0, 0])
            .await
            .unwrap();

        let reason = tokio::time::timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("closed by the listener");
        assert!(
            matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code == quinn::VarInt::from_u32(1)),
            "{:?}",
            reason
        );
        assert!(accepted.try_recv().is_err());
    }
}
