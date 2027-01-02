//! On-disk path constants owned by Portalis.

/// File extensions and defaults that define the on-disk contract.
pub const CONFIG_NAME: &str = "config.port";
pub const DEFAULT_PREFIX: &str = "/usr";
pub const DEFAULT_BUILD_SYSTEM: &str = "autotools";
/// Absolute location of the configuration directory, for callers that have no
/// `Paths` (the build sandbox masks it).
pub const ETC_DIR: &str = "/etc/portalis";
/// Store directory on the live system.
pub const STORE_PATH: &str = "/portalis/store";
/// Root of every persistent file Portalis owns.
pub const VAR_ROOT: &str = "/portalis";
pub const DB_DIR: &str = "/portalis/db";
pub const STATE_DIR: &str = "/portalis/db/state";
pub const STORES_DIR: &str = "/portalis/stores";
pub const ARCHIVE_DIR: &str = "/portalis/archive";
pub const ARCHIVE_CONFIGS_DIR: &str = "/portalis/archive/configs";
pub const ARCHIVE_STORES_DIR: &str = "/portalis/archive/stores";
pub const HOST_DEPS_DIR: &str = "/portalis/db/host-deps";
pub const RECOVERY_DIR: &str = "/portalis/db/state/recovery";
pub const BUILDS_DIR: &str = "/portalis/db/builds";
/// Prefix of operation journal files kept below [`RECOVERY_DIR`].
pub const OPERATION_JOURNAL_PREFIX: &str = "operation-journal-";
