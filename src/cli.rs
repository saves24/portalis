//! The command line surface.

use crate::util;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = crate::COMMAND_NAME,
    disable_version_flag = true,
    about = "Portalis package manager (offline, hash-locked)"
)]
pub(crate) struct Cli {
    /// Print the Portalis version
    #[arg(short = 'V', long = "version", action = clap::ArgAction::SetTrue)]
    pub(crate) version: bool,
    /// Internal installer probe: print the version without creating data directories
    #[arg(long = "version-probe", hide = true, action = clap::ArgAction::SetTrue)]
    pub(crate) version_probe: bool,
    /// Show one package in detail
    #[arg(long, value_name = "PACKAGE")]
    pub(crate) show: Option<String>,
    /// Find the package that owns a path
    #[arg(long, value_name = "PATH")]
    pub(crate) file: Option<String>,
    /// List installation generations
    #[arg(long)]
    pub(crate) history: bool,
    /// Report stores, rows and links that nothing references
    #[arg(long)]
    pub(crate) orphans: bool,
    /// Check every activated file against its hash
    #[arg(long)]
    pub(crate) verify: bool,
    /// Check that every recipe parses
    #[arg(long)]
    pub(crate) check: bool,
    /// List build logs for a package, or print the tail with --tail
    #[arg(long, value_name = "PACKAGE")]
    pub(crate) logs: Option<String>,
    /// Print the last N lines of the build log
    #[arg(long, value_name = "LINES", requires = "logs")]
    pub(crate) tail: Option<usize>,
    /// Silence the progress lines a long command prints while it works
    #[arg(long)]
    pub(crate) quiet: bool,
    /// Drop the record that blocks write commands, after printing what it names
    #[arg(long)]
    pub(crate) discard_recovery: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Build and apply a package from one or more archives
    Install {
        /// Archive paths
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
        /// Install an archive into an application container
        #[arg(long)]
        container: bool,
        /// Package name for a bare ELF executable
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Package version for a bare ELF executable
        #[arg(long = "version", value_name = "VERSION")]
        version: Option<String>,
    },
    /// Upgrade one or more installed packages from archives
    Upgrade {
        /// Archive paths
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
        /// Upgrade an application container
        #[arg(long)]
        container: bool,
        /// Package name for a bare ELF executable
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Package version for a bare ELF executable
        #[arg(long = "version", value_name = "VERSION")]
        version: Option<String>,
    },
    /// Unlink a package, optionally deleting its store directory
    Remove {
        /// Package name
        #[arg(value_name = "NAME")]
        name: String,
        /// Also delete the store once no process holds it; a retained generation
        /// keeps it unless --force is also given
        #[arg(long)]
        purge: bool,
        /// Drop a staged copy only; the installed version stays
        #[arg(long = "pending")]
        pending_only: bool,
        /// Remove even when a file is in use, the store is busy, or another package depends on it
        #[arg(long)]
        force: bool,
        /// Remove an application container
        #[arg(long)]
        container: bool,
    },
    /// List host packages, or application containers with --container
    Ls {
        /// List application containers
        #[arg(long)]
        container: bool,
    },
    /// Restore a generation, a system package version, or a container version
    Rollback {
        #[arg(value_name = "GENERATION|PACKAGE|SOFTWARE")]
        target: String,
        #[arg(value_name = "VERSION")]
        version: Option<String>,
        /// Roll back an application container instead of a system package
        #[arg(long)]
        container: bool,
    },
    /// Remove old logs, unused stores and stale build trees
    Clean {
        #[arg(long)]
        logs: bool,
        #[arg(long)]
        store: bool,
        #[arg(long)]
        backups: bool,
        #[arg(long)]
        yes: bool,
        /// Remove inactive application containers
        #[arg(long)]
        container: bool,
    },
    /// Point a bare command at a container selected by <software>@<id>
    Switch {
        #[arg(long)]
        container: bool,
        #[arg(value_name = "SELECTOR")]
        selector: String,
    },
    /// Show host or container software for a name or selector
    Which {
        /// Query application containers
        #[arg(long)]
        container: bool,
        #[arg(value_name = "SOFTWARE|SELECTOR")]
        query: String,
    },
    /// Inspect or change application-container permissions
    Permissions {
        #[command(subcommand)]
        action: PermissionAction,
    },
    /// Internal: run the Landlock fallback of an old launcher
    #[command(name = "__landlock-exec", hide = true)]
    LandlockExec {
        root: String,
        package: String,
        target: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Report database, store, link and sandbox health; a legacy data layout
    /// must be migrated by a write command first
    Doctor,
    /// Generate package-local declarations from an archive or directory
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Generate declarations for one archive or every archive in a directory
    Set {
        #[arg(value_name = "ARCHIVE|DIRECTORY")]
        path: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum PermissionAction {
    /// List permissions for selectors, or every container with --all
    List {
        #[arg(long)]
        all: bool,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Enable or disable every leaf in a category
    Category {
        category: String,
        #[arg(value_name = "on|off")]
        state: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Enable one leaf permission
    Allow {
        permission: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Disable one leaf permission
    Deny {
        permission: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Set every permission back to the default: denied
    Reset {
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Grant read-only or read-write access to an existing path
    Path {
        #[arg(value_name = "read|rw")]
        mode: String,
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Remove a custom path grant
    Unpath {
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Expose an existing host path read-only below /host
    #[command(name = "hostpath")]
    HostPath {
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Remove a host path view
    #[command(name = "unhostpath")]
    UnhostPath {
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Grant one device node from /dev
    Device {
        #[arg(value_name = "rw")]
        mode: String,
        #[arg(value_name = "DEVICE")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
    /// Remove one device-node grant
    Undevice {
        #[arg(value_name = "DEVICE")]
        path: String,
        #[arg(value_name = "SELECTOR")]
        selectors: Vec<String>,
    },
}

/// Builds, verifies and activates one archive.
#[derive(Clone, Copy)]
pub(crate) struct InstallFlags {
    pub(crate) force: bool,
    pub(crate) allow_unsigned: bool,
    pub(crate) local: bool,
    pub(crate) dry_run: bool,
    pub(crate) keep_privileged: bool,
    pub(crate) update_pin: bool,
    pub(crate) allow_path_leak: bool,
}

/// Name and version taken from the command line; they only apply to a bare ELF.
#[derive(Default)]
pub(crate) struct InstallNames {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
}

impl InstallNames {
    pub(crate) fn any(&self) -> bool {
        self.name.is_some() || self.version.is_some()
    }
}

pub(crate) fn install_flags() -> InstallFlags {
    InstallFlags {
        force: util::env_flag("PORTALIS_FORCE"),
        allow_unsigned: util::env_flag("PORTALIS_ALLOW_UNSIGNED"),
        local: util::env_flag("PORTALIS_LOCAL"),
        dry_run: util::env_flag("PORTALIS_DRY_RUN"),
        keep_privileged: util::root_env_flag("PORTALIS_KEEP_PRIVILEGED"),
        update_pin: util::env_flag("PORTALIS_UPDATE_PIN"),
        allow_path_leak: util::env_flag("PORTALIS_ALLOW_PATH_LEAK"),
    }
}
