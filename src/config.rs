//! Configuration loading and validation from TOML files and CLI flags.

use std::{
    borrow::Cow,
    collections::HashSet,
    fmt, fs, io,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use clap::Parser;
use figment::{
    Figment,
    providers::{Format, Serialized, Toml},
};
use schemars::{JsonSchema, Schema, SchemaGenerator, generate::SchemaSettings, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{
    log_limit::{
        DEFAULT_LOG_RATE_LIMIT_BURST, DEFAULT_LOG_RATE_LIMIT_INTERVAL_SECS, LogRateLimitConfig,
    },
    nft::{TimeoutPolicy, nlmsg::SetId},
};

/// Default Unix domain socket path.
pub const DEFAULT_SOCKET_PATH: &str = "/run/nft-blockd/nft-blockd.sock";
/// Default batch coalescing window in milliseconds.
pub const DEFAULT_BATCH_WINDOW_MS: u64 = 2000;
/// Default maximum unique IPs buffered per set before forcing an early flush.
pub const DEFAULT_MAX_BATCH_SIZE: u64 = 100_000;
/// Default maximum elements submitted per atomic `nftnl` kernel batch.
pub const DEFAULT_KERNEL_CHUNK_SIZE: u64 = 4_096;
/// Default maximum pipelined in-flight commands per client connection.
pub const DEFAULT_MAX_IN_FLIGHT: u64 = 8_192;
/// Default maximum concurrent client connections.
pub const DEFAULT_MAX_CONNECTIONS: u64 = 256;

const MAX_KERNEL_CHUNK_SIZE: u64 = 65_536;
const MAX_IN_FLIGHT_LIMIT: u64 = 1_048_576;
const MAX_CONNECTIONS_LIMIT: u64 = 65_536;

/// Validated Unix file permission mode (`0..=0o7777`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketMode(u32);

impl SocketMode {
    /// Default socket mode (`0660`), restricting socket access to the service owner and group
    /// alongside `SO_PEERCRED` UID enforcement.
    pub const DEFAULT: Self = Self(0o660);

    /// Maximum legal Unix permission bitmask (`07777`).
    pub const MAX: u32 = 0o7777;

    /// Returns the validated raw Unix mode bits.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl Default for SocketMode {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TryFrom<u32> for SocketMode {
    type Error = String;

    fn try_from(mode: u32) -> Result<Self, Self::Error> {
        if mode > Self::MAX {
            return Err(format!("file mode out of range (max 07777): 0o{mode:o}"));
        }
        Ok(Self(mode))
    }
}

impl FromStr for SocketMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        parse_octal_mode(raw)
    }
}

impl fmt::Display for SocketMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0{:03o}", self.0)
    }
}

impl Serialize for SocketMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for SocketMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SocketModeVisitor;

        impl de::Visitor<'_> for SocketModeVisitor {
            type Value = SocketMode;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an octal integer (e.g. 0o660) or octal string (e.g. \"0660\")")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let mode = u32::try_from(value).map_err(|_| {
                    E::custom(format!("file mode out of range (max 07777): {value}"))
                })?;
                SocketMode::try_from(mode).map_err(E::custom)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let mode = u32::try_from(value).map_err(|_| {
                    E::custom(format!("file mode out of range (max 07777): {value}"))
                })?;
                SocketMode::try_from(mode).map_err(E::custom)
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_octal_mode(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(SocketModeVisitor)
    }
}

impl JsonSchema for SocketMode {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("SocketMode")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::SocketMode"))
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "oneOf": [
                {
                    "title": "Octal integer (e.g. 0o660)",
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 4095
                },
                {
                    "title": "Octal string (e.g. \"0660\")",
                    "type": "string",
                    "pattern": "^(0o)?[0-7]{1,4}$"
                }
            ]
        })
    }
}

/// Numeric Unix user ID (UID) permitted to connect via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
struct AllowedUid(u32);

impl JsonSchema for AllowedUid {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("AllowedUid")
    }

    fn schema_id() -> Cow<'static, str> {
        Cow::Borrowed(concat!(module_path!(), "::AllowedUid"))
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "integer",
            "format": "uint32",
            "minimum": 0,
            "description": "Required numeric Unix user ID (UID) permitted to connect via `SO_PEERCRED`. Overridden by `--allow-uid`."
        })
    }
}

/// Errors returned while loading or validating daemon configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// Failed to read the TOML file passed to `--config`.
    ReadFile { path: PathBuf, source: io::Error },
    /// Failed to parse or merge configuration via Figment.
    Extract { source: Box<figment::Error> },
    /// A configuration field is missing or violates a domain invariant.
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFile { path, source } => {
                write!(f, "failed to read config file '{}': {source}", path.display())
            }
            Self::Extract { source } => write!(f, "failed to parse configuration: {source}"),
            Self::Validation(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadFile { source, .. } => Some(source),
            Self::Extract { source } => Some(source),
            Self::Validation(_) => None,
        }
    }
}

impl From<figment::Error> for ConfigError {
    fn from(source: figment::Error) -> Self {
        Self::Extract { source: Box::new(source) }
    }
}

/// Unix-socket daemon for managing nftables IP sets via libnftnl.
// Overridable fields use `Option<T>` so omitted CLI flags preserve `--config` TOML values.
#[derive(Debug, Parser, Serialize)]
#[command(
    name = "nft-blockd",
    about = "Unix-socket daemon for managing nftables IP sets via libnftnl",
    long_about = None
)]
pub struct Cli {
    /// Path to a TOML configuration file (CLI flags override file settings).
    #[arg(short = 'c', long, value_name = "PATH")]
    #[serde(skip)]
    pub config: Option<PathBuf>,

    /// Path to the Unix domain socket to listen on [default: /run/nft-blockd/nft-blockd.sock].
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,

    /// File mode (octal) applied to the Unix socket after binding (e.g. 0660) [default: 0660].
    #[arg(long, value_parser = parse_octal_mode)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_mode: Option<SocketMode>,

    /// Allowed client UIDs (checked via SO_PEERCRED). Required via CLI or config file.
    /// Repeat flag or use comma-separated values (e.g. --allow-uid 0,1000).
    #[arg(long = "allow-uid", value_delimiter = ',')]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_uid: Option<Vec<u32>>,

    /// Allowed nftables sets that clients may access via ADD, DEL, or LIST, in `FAMILY/TABLE/SET`
    /// form (e.g. `inet/filter/blocklist_v4`). Required via CLI or config file.
    /// Repeat flag or use comma-separated values.
    #[arg(
        long = "allowed-sets",
        alias = "allow-set",
        value_delimiter = ',',
        value_name = "FAMILY/TABLE/SET"
    )]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_sets: Option<Vec<SetId>>,

    /// Allow clients to enumerate elements via LIST on sets in `allowed_sets` [default: true].
    /// Pass `--allow-list=false` to disable kernel IP-set enumeration completely.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_list: Option<bool>,

    /// Default batching window in milliseconds when a client enables batching (0 disables wait) [default: 2000].
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_window_ms: Option<u64>,

    /// Default behavior for ADD requests that omit `batch` [default: false].
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_by_default: Option<bool>,

    /// Maximum unique IPs buffered per set before forcing an early batch flush [default: 100000].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_batch_size: Option<u64>,

    /// Maximum elements sent per atomic nftnl kernel Batch transaction [default: 4096].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=65_536))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_chunk_size: Option<u64>,

    /// Default element timeout in seconds when ADD omits `timeout`. If omitted, kernel set default applies.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_timeout_secs: Option<u64>,

    /// Optional maximum element timeout in seconds accepted by ADD requests (minimum 1).
    /// Requests exceeding this cap are rejected.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_timeout_secs: Option<u64>,

    /// Require every ADD operation to result in a finite kernel element timeout [default: false].
    /// Enforced automatically whenever `privacy_logging` or `max_timeout_secs` is enabled.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_timeout: Option<bool>,

    /// Maximum pipelined in-flight commands per client connection [default: 8192].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1_048_576))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u64>,

    /// Maximum concurrent client connections [default: 256].
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=65_536))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u64>,

    /// Rate-limiting interval in seconds per log callsite (0 disables rate limiting) [default: 10].
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_rate_limit_interval_secs: Option<u64>,

    /// Maximum log events allowed per callsite within one interval (0 disables rate limiting) [default: 20].
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_rate_limit_burst: Option<u32>,

    /// Redact IP addresses so they are never written to logs or journald [default: false].
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy_logging: Option<bool>,
}

/// Configuration schema for the `nft-blockd` Linux nftables IP blocklist Netlink daemon.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "nft-blockd configuration")]
struct RawConfig {
    /// Path to the Unix domain socket that nft-blockd binds and listens on.
    /// Overridden by `--socket`.
    #[serde(default = "default_socket_path")]
    #[schemars(length(min = 1))]
    socket: PathBuf,

    /// Octal Unix file permission mode applied to the listening socket after binding (max `0o7777`).
    /// Accepts a TOML octal integer (`0o660`) or an octal string (`"0660"`).
    /// Overridden by `--socket-mode`.
    #[serde(default)]
    socket_mode: SocketMode,

    /// Required non-empty list of numeric Unix user IDs (UIDs) permitted to connect,
    /// enforced via `SO_PEERCRED`. Overridden by `--allow-uid`.
    #[serde(default)]
    #[schemars(length(min = 1))]
    allow_uid: Vec<AllowedUid>,

    /// Required non-empty list of nftables sets that clients may access via ADD, DEL, or LIST,
    /// in `FAMILY/TABLE/SET` form (supported families: `inet`, `ip`, `ipv4`, `ip6`, `ipv6`).
    /// Overridden by `--allowed-sets`.
    #[serde(default)]
    #[schemars(length(min = 1))]
    allowed_sets: Vec<SetId>,

    /// Permit clients to enumerate elements via `LIST` on sets listed in `allowed_sets`.
    /// Set to `false` to disable kernel IP-set enumeration completely.
    /// Overridden by `--allow-list`.
    #[serde(default = "default_allow_list")]
    allow_list: bool,

    /// Coalescing window in milliseconds for batched ADD requests before flushing to the kernel
    /// (`0` disables waiting). Overridden by `--batch-window-ms`.
    #[serde(default = "default_batch_window_ms")]
    batch_window_ms: u64,

    /// Default batching behavior when an ADD request omits the `batch` field.
    /// Overridden by `--batch-by-default`.
    #[serde(default)]
    batch_by_default: bool,

    /// Maximum number of unique IP addresses buffered per set before forcing an early batch flush
    /// (minimum `1`). Overridden by `--max-batch-size`.
    #[serde(default = "default_max_batch_size")]
    #[schemars(range(min = 1))]
    max_batch_size: u64,

    /// Maximum number of set elements submitted per atomic `nftnl` kernel batch transaction
    /// (`1..=65536`). Overridden by `--kernel-chunk-size`.
    #[serde(default = "default_kernel_chunk_size")]
    #[schemars(range(min = 1, max = 65_536))]
    kernel_chunk_size: u64,

    /// Default element timeout in seconds applied when an ADD request omits `timeout`.
    /// Omit to defer to the kernel set's configured default timeout (requires `flags timeout`).
    /// Overridden by `--default-timeout-secs`.
    #[serde(default)]
    default_timeout_secs: Option<u64>,

    /// Optional maximum element timeout in seconds accepted by ADD requests (minimum `1`).
    /// Requests specifying a larger `timeout`, or deferring to a kernel set without a finite
    /// default timeout within this cap, are rejected. Overridden by `--max-timeout-secs`.
    #[serde(default)]
    #[schemars(range(min = 1))]
    max_timeout_secs: Option<u64>,

    /// Require every ADD operation to target a `flags timeout` set with either a non-zero element
    /// timeout or a finite kernel set-level timeout (also enforced automatically when
    /// `privacy_logging` or `max_timeout_secs` is enabled). Overridden by `--require-timeout`.
    #[serde(default)]
    require_timeout: bool,

    /// Maximum pipelined in-flight commands buffered per client connection (`1..=1048576`).
    /// Overridden by `--max-in-flight`.
    #[serde(default = "default_max_in_flight")]
    #[schemars(range(min = 1, max = 1_048_576))]
    max_in_flight: u64,

    /// Maximum concurrent client connections accepted on the Unix socket (`1..=65536`).
    /// Overridden by `--max-connections`.
    #[serde(default = "default_max_connections")]
    #[schemars(range(min = 1, max = 65_536))]
    max_connections: u64,

    /// Fixed window duration in seconds for per-callsite log rate limiting to avoid journald spam
    /// (`0` disables rate limiting). Overridden by `--log-rate-limit-interval-secs`.
    #[serde(default = "default_log_rate_limit_interval_secs")]
    log_rate_limit_interval_secs: u64,

    /// Maximum number of log events emitted per callsite within each rate-limit window before
    /// suppressing excess messages (`0` disables rate limiting). Overridden by `--log-rate-limit-burst`.
    #[serde(default = "default_log_rate_limit_burst")]
    log_rate_limit_burst: u32,

    /// Redact IPv4 and IPv6 addresses so they are never written to logs or journald.
    /// Overridden by `--privacy-logging`.
    #[serde(default)]
    privacy_logging: bool,
}

/// Generates a pretty-printed JSON Schema (Draft-07) for `nft-blockd.toml`.
///
/// # Errors
///
/// Returns a [`serde_json::Error`] if schema serialization fails.
pub fn generate_config_schema_json() -> Result<String, serde_json::Error> {
    let generator = SchemaSettings::draft07().into_generator();
    let mut schema = generator.into_root_schema_for::<RawConfig>();
    if let Some(root) = schema.as_object_mut() {
        root.insert("required".to_owned(), serde_json::json!(["allow_uid", "allowed_sets"]));
        if let Some(props) = root.get_mut("properties").and_then(serde_json::Value::as_object_mut) {
            for key in ["allow_uid", "allowed_sets"] {
                if let Some(prop) = props.get_mut(key).and_then(serde_json::Value::as_object_mut) {
                    prop.remove("default");
                }
            }
        }
    }
    let mut json = serde_json::to_string_pretty(&schema)?;
    json.push('\n');
    Ok(json)
}

fn default_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

const fn default_allow_list() -> bool {
    true
}

const fn default_batch_window_ms() -> u64 {
    DEFAULT_BATCH_WINDOW_MS
}

const fn default_max_batch_size() -> u64 {
    DEFAULT_MAX_BATCH_SIZE
}

const fn default_kernel_chunk_size() -> u64 {
    DEFAULT_KERNEL_CHUNK_SIZE
}

const fn default_max_in_flight() -> u64 {
    DEFAULT_MAX_IN_FLIGHT
}

const fn default_max_connections() -> u64 {
    DEFAULT_MAX_CONNECTIONS
}

const fn default_log_rate_limit_interval_secs() -> u64 {
    DEFAULT_LOG_RATE_LIMIT_INTERVAL_SECS
}

const fn default_log_rate_limit_burst() -> u32 {
    DEFAULT_LOG_RATE_LIMIT_BURST
}

/// Validated runtime configuration for `nft-blockd`.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub socket: PathBuf,
    pub socket_mode: SocketMode,
    pub allowed_uids: HashSet<u32>,
    pub allowed_sets: HashSet<SetId>,
    pub allow_list: bool,
    pub batch_window: Duration,
    pub batch_by_default: bool,
    pub max_batch_size: usize,
    pub kernel_chunk_size: usize,
    pub default_timeout: Option<Duration>,
    pub max_timeout: Option<Duration>,
    pub require_timeout: bool,
    pub max_in_flight: usize,
    pub max_connections: usize,
    pub log_rate_limit: LogRateLimitConfig,
    pub privacy_logging: bool,
}

impl TryFrom<RawConfig> for AppConfig {
    type Error = ConfigError;

    fn try_from(raw: RawConfig) -> Result<Self, Self::Error> {
        if raw.socket.as_os_str().is_empty() {
            return Err(ConfigError::Validation("socket path must not be empty".to_owned()));
        }

        if raw.allow_uid.is_empty() {
            return Err(ConfigError::Validation(
                "missing required parameter: --allow-uid (or `allow_uid` in TOML config) must specify at least one UID"
                    .to_owned(),
            ));
        }
        let allowed_uids: HashSet<u32> = raw.allow_uid.into_iter().map(|uid| uid.0).collect();

        if raw.allowed_sets.is_empty() {
            return Err(ConfigError::Validation(
                "missing required parameter: --allowed-sets (or `allowed_sets` in TOML config) must specify at least one FAMILY/TABLE/SET target"
                    .to_owned(),
            ));
        }
        let allowed_sets: HashSet<SetId> = raw.allowed_sets.into_iter().collect();

        if raw.max_batch_size < 1 {
            return Err(ConfigError::Validation("max_batch_size must be at least 1".to_owned()));
        }
        let max_batch_size = usize::try_from(raw.max_batch_size)
            .map_err(|_| ConfigError::Validation("max_batch_size out of range".to_owned()))?;

        if !(1..=MAX_KERNEL_CHUNK_SIZE).contains(&raw.kernel_chunk_size) {
            return Err(ConfigError::Validation(format!(
                "kernel_chunk_size must be within 1..={MAX_KERNEL_CHUNK_SIZE}"
            )));
        }
        let kernel_chunk_size = usize::try_from(raw.kernel_chunk_size)
            .map_err(|_| ConfigError::Validation("kernel_chunk_size out of range".to_owned()))?;

        if !(1..=MAX_IN_FLIGHT_LIMIT).contains(&raw.max_in_flight) {
            return Err(ConfigError::Validation(format!(
                "max_in_flight must be within 1..={MAX_IN_FLIGHT_LIMIT}"
            )));
        }
        let max_in_flight = usize::try_from(raw.max_in_flight)
            .map_err(|_| ConfigError::Validation("max_in_flight out of range".to_owned()))?;

        if !(1..=MAX_CONNECTIONS_LIMIT).contains(&raw.max_connections) {
            return Err(ConfigError::Validation(format!(
                "max_connections must be within 1..={MAX_CONNECTIONS_LIMIT}"
            )));
        }
        let max_connections = usize::try_from(raw.max_connections)
            .map_err(|_| ConfigError::Validation("max_connections out of range".to_owned()))?;

        if let Some(secs) = raw.default_timeout_secs
            && secs.checked_mul(1000).is_none()
        {
            return Err(ConfigError::Validation(
                "default_timeout_secs overflows millisecond representation".to_owned(),
            ));
        }

        if let Some(max_secs) = raw.max_timeout_secs {
            if max_secs < 1 {
                return Err(ConfigError::Validation(
                    "max_timeout_secs must be at least 1".to_owned(),
                ));
            }
            if max_secs.checked_mul(1000).is_none() {
                return Err(ConfigError::Validation(
                    "max_timeout_secs overflows millisecond representation".to_owned(),
                ));
            }
            if let Some(default_secs) = raw.default_timeout_secs
                && default_secs > max_secs
            {
                return Err(ConfigError::Validation(
                    "default_timeout_secs must not exceed max_timeout_secs".to_owned(),
                ));
            }
        }

        Ok(Self {
            socket: raw.socket,
            socket_mode: raw.socket_mode,
            allowed_uids,
            allowed_sets,
            allow_list: raw.allow_list,
            batch_window: Duration::from_millis(raw.batch_window_ms),
            batch_by_default: raw.batch_by_default,
            max_batch_size,
            kernel_chunk_size,
            default_timeout: raw.default_timeout_secs.map(Duration::from_secs),
            max_timeout: raw.max_timeout_secs.map(Duration::from_secs),
            require_timeout: raw.require_timeout,
            max_in_flight,
            max_connections,
            log_rate_limit: LogRateLimitConfig {
                interval: Duration::from_secs(raw.log_rate_limit_interval_secs),
                burst: raw.log_rate_limit_burst,
            },
            privacy_logging: raw.privacy_logging,
        })
    }
}

impl AppConfig {
    /// Builds and validates [`AppConfig`] from optional TOML `--config` and CLI overrides.
    ///
    /// Precedence (lowest to highest): built-in defaults -> TOML file -> CLI flags.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ReadFile`] if `--config` cannot be read,
    /// [`ConfigError::Extract`] if TOML parsing or type conversion fails, or
    /// [`ConfigError::Validation`] if required fields (`allow_uid`, `allowed_sets`)
    /// are missing or out of bounds.
    pub fn from_cli(cli: &Cli) -> Result<Self, ConfigError> {
        let toml_source = match &cli.config {
            Some(path) => Some(read_config_file(path)?),
            None => None,
        };
        Self::from_toml_and_cli(toml_source.as_deref(), cli)
    }

    fn from_toml_and_cli(toml_source: Option<&str>, cli: &Cli) -> Result<Self, ConfigError> {
        let mut figment = Figment::new();
        if let Some(toml_str) = toml_source {
            figment = figment.merge(Toml::string(toml_str));
        }
        figment = figment.merge(Serialized::defaults(cli));

        let raw: RawConfig = figment.extract()?;
        Self::try_from(raw)
    }

    /// Returns `true` if `set_id` is permitted for `ADD`, `DEL`, and `LIST`.
    #[must_use]
    pub fn is_set_allowed(&self, set_id: &SetId) -> bool {
        self.allowed_sets.contains(set_id)
    }

    /// Returns the effective [`TimeoutPolicy`] enforced on kernel `ADD` operations.
    #[must_use]
    pub const fn timeout_policy(&self) -> TimeoutPolicy {
        TimeoutPolicy {
            require_finite_timeout: self.require_timeout || self.privacy_logging,
            max_timeout: self.max_timeout,
        }
    }
}

fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path)
        .map_err(|source| ConfigError::ReadFile { path: path.to_path_buf(), source })
}

fn parse_octal_mode(raw: &str) -> Result<SocketMode, String> {
    let trimmed = raw.strip_prefix("0o").unwrap_or(raw);
    let mode =
        u32::from_str_radix(trimmed, 8).map_err(|_| format!("invalid octal file mode: {raw}"))?;
    SocketMode::try_from(mode)
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test assertions require valid fixtures")]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn missing_required_params_fails_with_error() {
        let cli = Cli::try_parse_from(["nft-blockd"]).expect("CLI parse should succeed");
        let err = AppConfig::from_cli(&cli).expect_err("missing required params must fail");
        assert!(err.to_string().contains("allow-uid"));

        let cli_only_uid = Cli::try_parse_from(["nft-blockd", "--allow-uid", "0"])
            .expect("CLI parse should succeed");
        let err = AppConfig::from_cli(&cli_only_uid).expect_err("missing allowed-sets must fail");
        assert!(err.to_string().contains("allowed-sets"));

        let cli_only_sets =
            Cli::try_parse_from(["nft-blockd", "--allowed-sets", "inet/filter/block4"])
                .expect("CLI parse should succeed");
        let err = AppConfig::from_cli(&cli_only_sets).expect_err("missing allow-uid must fail");
        assert!(err.to_string().contains("allow-uid"));
    }

    #[test]
    fn cli_required_params_build_with_defaults() {
        let cli = Cli::try_parse_from([
            "nft-blockd",
            "--allow-uid",
            "0,1000",
            "--allowed-sets",
            "inet/filter/block4,ip6/raw/block6",
            "--allow-set",
            "ip/nat/temp_drop",
        ])
        .expect("CLI args with required fields should parse");
        let cfg = AppConfig::from_cli(&cli).expect("config should build");

        assert_eq!(cfg.socket, PathBuf::from(DEFAULT_SOCKET_PATH));
        assert_eq!(cfg.socket_mode, SocketMode::DEFAULT);
        assert_eq!(cfg.socket_mode.as_u32(), 0o660);
        assert!(cfg.allow_list);
        assert_eq!(cfg.max_timeout, None);
        assert!(!cfg.require_timeout);
        assert!(cfg.allowed_uids.contains(&0));
        assert!(cfg.allowed_uids.contains(&1000));
        assert!(cfg.is_set_allowed(&SetId::from_str("inet/filter/block4").expect("valid")));
        assert!(cfg.is_set_allowed(&SetId::from_str("ipv6/raw/block6").expect("valid")));
        assert!(cfg.is_set_allowed(&SetId::from_str("ipv4/nat/temp_drop").expect("valid")));
        assert!(!cfg.is_set_allowed(&SetId::from_str("inet/filter/other").expect("valid")));
        assert_eq!(cfg.log_rate_limit, LogRateLimitConfig::default());
    }

    #[test]
    fn toml_provides_required_params_and_cli_overrides_selective_fields() {
        let toml = r#"
            socket = "/run/custom/nft.sock"
            socket_mode = 0o660
            allow_uid = [0, 1001]
            allowed_sets = ["inet/filter/blocklist_v4", "inet/filter/blocklist_v6"]
            batch_window_ms = 5000
            batch_by_default = true
            max_batch_size = 50000
            kernel_chunk_size = 1024
            default_timeout_secs = 1800
            max_in_flight = 4096
            max_connections = 64
            log_rate_limit_interval_secs = 30
            log_rate_limit_burst = 5
        "#;

        let cli_no_overrides = Cli::try_parse_from(["nft-blockd"]).expect("empty CLI should parse");
        let cfg = AppConfig::from_toml_and_cli(Some(toml), &cli_no_overrides)
            .expect("TOML config should load");

        assert_eq!(cfg.socket, PathBuf::from("/run/custom/nft.sock"));
        assert_eq!(cfg.socket_mode.as_u32(), 0o660);
        assert_eq!(cfg.allowed_uids, HashSet::from([0, 1001]));
        assert_eq!(cfg.batch_window, Duration::from_millis(5000));
        assert!(cfg.batch_by_default);
        assert_eq!(cfg.max_batch_size, 50_000);
        assert_eq!(cfg.kernel_chunk_size, 1024);
        assert_eq!(cfg.default_timeout, Some(Duration::from_secs(1800)));
        assert_eq!(cfg.max_in_flight, 4096);
        assert_eq!(cfg.max_connections, 64);
        assert_eq!(
            cfg.log_rate_limit,
            LogRateLimitConfig { interval: Duration::from_secs(30), burst: 5 }
        );

        // CLI flags override TOML values without clobbering unspecified TOML fields.
        let cli_overrides = Cli::try_parse_from([
            "nft-blockd",
            "--batch-window-ms",
            "250",
            "--batch-by-default=false",
            "--log-rate-limit-burst",
            "100",
        ])
        .expect("override CLI should parse");
        let overridden = AppConfig::from_toml_and_cli(Some(toml), &cli_overrides)
            .expect("merged config should load");

        assert_eq!(overridden.socket, PathBuf::from("/run/custom/nft.sock"));
        assert_eq!(overridden.batch_window, Duration::from_millis(250));
        assert!(!overridden.batch_by_default);
        assert_eq!(overridden.log_rate_limit.interval, Duration::from_secs(30));
        assert_eq!(overridden.log_rate_limit.burst, 100);
    }

    #[test]
    fn split_required_params_between_toml_and_cli_succeeds() {
        let toml = r#"allow_uid = [0]"#;
        let cli = Cli::try_parse_from(["nft-blockd", "--allowed-sets", "inet/filter/block4"])
            .expect("CLI should parse");
        let cfg = AppConfig::from_toml_and_cli(Some(toml), &cli)
            .expect("combining TOML allow_uid and CLI allowed-sets should succeed");

        assert!(cfg.allowed_uids.contains(&0));
        assert!(cfg.is_set_allowed(&SetId::from_str("inet/filter/block4").expect("valid")));
    }

    #[test]
    fn toml_accepts_octal_string_socket_mode_and_rejects_unknown_fields() {
        let toml_str_mode = r#"
            socket_mode = "0640"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
        "#;
        let cli = Cli::try_parse_from(["nft-blockd"]).expect("CLI should parse");
        let cfg = AppConfig::from_toml_and_cli(Some(toml_str_mode), &cli)
            .expect("octal string socket_mode should parse");
        assert_eq!(cfg.socket_mode.as_u32(), 0o640);

        let toml_unknown = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            unknown_typo_option = 42
        "#;
        let err = AppConfig::from_toml_and_cli(Some(toml_unknown), &cli)
            .expect_err("unknown TOML field must be rejected");
        assert!(err.to_string().contains("unknown_typo_option"));
    }

    #[test]
    fn toml_rejects_empty_required_arrays_and_invalid_bounds() {
        let cli = Cli::try_parse_from(["nft-blockd"]).expect("CLI should parse");

        let empty_uid = r#"
            allow_uid = []
            allowed_sets = ["inet/filter/block4"]
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(empty_uid), &cli).is_err());

        let empty_sets = r#"
            allow_uid = [0]
            allowed_sets = []
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(empty_sets), &cli).is_err());

        let bad_chunk = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            kernel_chunk_size = 0
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(bad_chunk), &cli).is_err());

        let bad_mode = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            socket_mode = 0o10000
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(bad_mode), &cli).is_err());
    }

    #[test]
    fn missing_config_file_returns_read_error() {
        let cli = Cli::try_parse_from([
            "nft-blockd",
            "--config",
            "/nonexistent/path/nft-blockd.toml",
            "--allow-uid",
            "0",
            "--allowed-sets",
            "inet/filter/block4",
        ])
        .expect("CLI should parse");
        let err = AppConfig::from_cli(&cli).expect_err("missing config file must fail");
        assert!(matches!(err, ConfigError::ReadFile { .. }));
    }

    #[test]
    fn allowed_sets_rejects_malformed_specifier() {
        let res = Cli::try_parse_from(["nft-blockd", "--allowed-sets", "inet/missing_set"]);
        assert!(res.is_err());

        let res_bad_family =
            Cli::try_parse_from(["nft-blockd", "--allowed-sets", "arp/filter/block4"]);
        assert!(res_bad_family.is_err());
    }

    #[test]
    fn batch_by_default_bare_flag_sets_true() {
        let cli = Cli::try_parse_from([
            "nft-blockd",
            "--batch-by-default",
            "--allow-uid",
            "0",
            "--allowed-sets",
            "inet/filter/block4",
        ])
        .expect("bare --batch-by-default should parse");
        let cfg = AppConfig::from_cli(&cli).expect("config should build");
        assert!(cfg.batch_by_default);
        assert!(!cfg.privacy_logging);
    }

    #[test]
    fn privacy_logging_flag_and_toml_override() {
        let cli_bare = Cli::try_parse_from([
            "nft-blockd",
            "--privacy-logging",
            "--allow-uid",
            "0",
            "--allowed-sets",
            "inet/filter/block4",
        ])
        .expect("bare --privacy-logging should parse");
        let cfg = AppConfig::from_cli(&cli_bare).expect("config should build");
        assert!(cfg.privacy_logging);

        let toml_enabled = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            privacy_logging = true
        "#;
        let cli_empty = Cli::try_parse_from(["nft-blockd"]).expect("empty CLI should parse");
        let cfg_toml = AppConfig::from_toml_and_cli(Some(toml_enabled), &cli_empty)
            .expect("TOML privacy_logging should load");
        assert!(cfg_toml.privacy_logging);

        let cli_disable = Cli::try_parse_from(["nft-blockd", "--privacy-logging=false"])
            .expect("--privacy-logging=false should parse");
        let cfg_override = AppConfig::from_toml_and_cli(Some(toml_enabled), &cli_disable)
            .expect("CLI override should disable privacy_logging");
        assert!(!cfg_override.privacy_logging);
    }

    #[test]
    fn allow_list_and_retention_options_parse_and_validate() {
        let toml = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            allow_list = false
            default_timeout_secs = 600
            max_timeout_secs = 3600
            require_timeout = true
        "#;
        let cli_empty = Cli::try_parse_from(["nft-blockd"]).expect("empty CLI should parse");
        let cfg = AppConfig::from_toml_and_cli(Some(toml), &cli_empty)
            .expect("retention config should load");
        assert!(!cfg.allow_list);
        assert_eq!(cfg.default_timeout, Some(Duration::from_secs(600)));
        assert_eq!(cfg.max_timeout, Some(Duration::from_secs(3600)));
        assert!(cfg.require_timeout);
        assert_eq!(
            cfg.timeout_policy(),
            TimeoutPolicy {
                require_finite_timeout: true,
                max_timeout: Some(Duration::from_secs(3600)),
            }
        );

        let cli_override = Cli::try_parse_from([
            "nft-blockd",
            "--allow-list=true",
            "--max-timeout-secs",
            "7200",
            "--require-timeout=false",
        ])
        .expect("override CLI should parse");
        let overridden = AppConfig::from_toml_and_cli(Some(toml), &cli_override)
            .expect("CLI overrides should apply");
        assert!(overridden.allow_list);
        assert_eq!(overridden.max_timeout, Some(Duration::from_secs(7200)));
        assert!(!overridden.require_timeout);

        // Reject default_timeout_secs > max_timeout_secs
        let bad_default = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            default_timeout_secs = 7200
            max_timeout_secs = 3600
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(bad_default), &cli_empty).is_err());

        // Reject max_timeout_secs = 0
        let zero_max = r#"
            allow_uid = [0]
            allowed_sets = ["inet/filter/block4"]
            max_timeout_secs = 0
        "#;
        assert!(AppConfig::from_toml_and_cli(Some(zero_max), &cli_empty).is_err());
    }

    #[test]
    fn sample_toml_and_schema_are_valid_and_in_sync() {
        let toml_str = include_str!("../nft-blockd.toml");
        let cli = Cli::try_parse_from(["nft-blockd"]).expect("CLI should parse");
        let cfg = AppConfig::from_toml_and_cli(Some(toml_str), &cli)
            .expect("sample nft-blockd.toml must parse cleanly");
        assert!(!cfg.allowed_uids.is_empty());
        assert!(!cfg.allowed_sets.is_empty());

        let generated = generate_config_schema_json().expect("schema generation should succeed");
        let checked_in = include_str!("../schema/config.schema.json");
        assert_eq!(
            checked_in, generated,
            "schema/config.schema.json is out of date; run `cargo run --bin gen_schema`"
        );
    }
}
