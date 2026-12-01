//! Config parsing.

use std::net::IpAddr;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use serde::Deserialize;

/// A fully-parsed config
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WireGuardConfig {
    /// Local interface configuration
    pub interface: InterfaceConfig,

    /// Remote peer configuration
    pub peer: PeerConfig,
}

impl WireGuardConfig {
    /// Parse the config from the given string or return an error.
    pub fn from_str(s: &str) -> Result<WireGuardConfig, quick_xml::DeError> {
        quick_xml::de::from_str(s)
    }
}

/// Local VPN interface specific configuration
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InterfaceConfig {
    /// Our local private key
    #[serde(deserialize_with = "private_key")]
    pub private_key: StaticSecret,

    /// Addresses to assign to local VPN interface
    pub address: Vec<IpNetwork>,

    /// DNS servers
    #[serde(default)]
    #[serde(rename = "DNS")]
    pub dns_servers: Vec<IpAddr>,

    /// DNS Search Domains
    #[serde(default)]
    #[serde(rename = "DNSSearch")]
    pub search_domains: Vec<String>,
}

/// Remote peer specific configuration
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PeerConfig {
    /// The remote endpoint's public key
    #[serde(deserialize_with = "public_key")]
    pub public_key: PublicKey,

    /// The port the remote endpoint is listening
    pub port: u16,

    /// The list of addresses that will get routed to the remote endpoint
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Vec<IpNetwork>,

    /// The list of addresses that won't get routed to the remote endpoint
    #[serde(default)]
    #[serde(rename = "ExcludedIPs")]
    pub excluded_ips: Vec<IpNetwork>,

    /// The interval at which to send KeepAlive packets.
    pub persistent_keepalive: Option<u16>,

    /// An optional pre-shared key to enable an additional layer of security
    #[serde(default)]
    #[serde(deserialize_with = "preshared_key")]
    pub preshared_key: Option<[u8; 32]>,
}

/// Decode a base64 encoded 32 byte key.
fn decode_key<E: serde::de::Error>(s: &str) -> Result<[u8; 32], E> {
    let bytes = STANDARD
        .decode(s.trim())
        .map_err(|e| E::custom(e.to_string()))?;
    bytes.try_into().map_err(|_| E::custom("invalid key length"))
}

fn private_key<'de, D>(deserializer: D) -> Result<StaticSecret, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    decode_key::<D::Error>(&s).map(StaticSecret::from)
}

fn public_key<'de, D>(deserializer: D) -> Result<PublicKey, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    decode_key::<D::Error>(&s).map(PublicKey::from)
}

fn preshared_key<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|s| decode_key::<D::Error>(&s))
        .transpose()
}
