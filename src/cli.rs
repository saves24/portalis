//! The command line surface.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = crate::COMMAND_NAME,
    disable_version_flag = true,
    about = "Portalis package manager"
)]
pub(crate) struct Cli {
    /// Print the Portalis version
    #[arg(short = 'V', long = "version", action = clap::ArgAction::SetTrue)]
    pub(crate) version: bool,
    /// Internal installer probe: print the version without creating data directories
    #[arg(long = "version-probe", hide = true, action = clap::ArgAction::SetTrue)]
    pub(crate) version_probe: bool,
    /// Silence the progress lines a long command prints while it works
    #[arg(long)]
    pub(crate) quiet: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Install one or more packages into application stores
    Install {
        /// Archive paths
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
    },
    /// Upgrade one or more application stores from archives
    Upgrade {
        /// Archive paths
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
    },
    /// Remove an application store by software name
    Remove {
        /// Software name or all
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// List application stores
    Ls,
    /// Roll back a software store to an older version
    Rollback {
        #[arg(value_name = "SOFTWARE")]
        target: String,
        #[arg(value_name = "VERSION")]
        version: String,
    },
    /// Remove inactive application stores
    Clean {
        #[arg(long)]
        yes: bool,
    },
    /// Show the installed application for a software name
    Which {
        #[arg(value_name = "SOFTWARE")]
        query: String,
    },
    /// Report health of the Portalis data layout
    Doctor,
    /// Show the current store unit configuration and status
    Config,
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
