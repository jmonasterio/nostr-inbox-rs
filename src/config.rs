use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Relay configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address to bind the relay
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,

    /// Optional TLS certificate path (for wss://)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,

    /// Optional TLS private key path (for wss://)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<String>,

    /// SQLite database path
    #[serde(default = "default_database_path")]
    pub database_path: String,

    /// Authorized pubkeys (hex) allowed to write events
    #[serde(default)]
    pub authorized_pubkeys: Vec<String>,

    /// Default TTL for non-mailbox events (hours)
    #[serde(default = "default_ttl_hours")]
    pub default_ttl_hours: u64,

    /// Maximum event content size in bytes
    #[serde(default = "default_max_event_size")]
    pub max_event_size_bytes: usize,

    /// Maximum input queue size
    #[serde(default = "default_queue_size")]
    pub input_queue_size: usize,

    /// Maximum output queue size
    #[serde(default = "default_queue_size")]
    pub output_queue_size: usize,

    /// Maximum events in dedup cache (must be > 0)
    #[serde(default = "default_dedup_cache_size")]
    pub dedup_cache_size: usize,

    /// Maximum connections
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

fn default_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_database_path() -> String {
    "./relay.db".to_string()
}

fn default_ttl_hours() -> u64 {
    168 // 7 days
}

fn default_max_event_size() -> usize {
    65536 // 64KB
}

fn default_queue_size() -> usize {
    10_000
}

fn default_dedup_cache_size() -> usize {
    100_000
}

fn default_max_connections() -> usize {
    1_000
}

impl Config {
    /// Validate config values to prevent panics
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.dedup_cache_size == 0 {
            return Err(ConfigError::InvalidDedupCacheSize);
        }
        if self.input_queue_size == 0 {
            return Err(ConfigError::InvalidQueueSize("input_queue_size"));
        }
        if self.output_queue_size == 0 {
            return Err(ConfigError::InvalidQueueSize("output_queue_size"));
        }
        if self.max_connections == 0 {
            return Err(ConfigError::InvalidMaxConnections);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum ConfigError {
    InvalidDedupCacheSize,
    InvalidQueueSize(&'static str),
    InvalidMaxConnections,
    Io(std::io::Error),
    Parse(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDedupCacheSize => write!(f, "dedup_cache_size must be > 0"),
            Self::InvalidQueueSize(name) => write!(f, "{} must be > 0", name),
            Self::InvalidMaxConnections => write!(f, "max_connections must be > 0"),
            Self::Io(e) => write!(f, "IO error: {}", e),
            Self::Parse(e) => write!(f, "Parse error: {}", e),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            tls_cert: None,
            tls_key: None,
            database_path: default_database_path(),
            authorized_pubkeys: vec![],
            default_ttl_hours: default_ttl_hours(),
            max_event_size_bytes: default_max_event_size(),
            input_queue_size: default_queue_size(),
            output_queue_size: default_queue_size(),
            dedup_cache_size: default_dedup_cache_size(),
            max_connections: default_max_connections(),
        }
    }
}

impl Config {
    /// Load config from JSON file, falling back to defaults
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(e))?;
        let config: Config = serde_json::from_str(&contents)
            .map_err(|e| ConfigError::Parse(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Try to load from file, use defaults if file doesn't exist
    pub fn load_or_default<P: AsRef<Path>>(path: P) -> Self {
        Self::from_file(path).unwrap_or_default()
    }
}
