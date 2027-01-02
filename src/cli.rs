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
    /// Manage Portalis profile and stores
    Profile {
        /// Use the user scope
        #[arg(long, global = true, action = clap::ArgAction::SetTrue, conflicts_with = "system")]
        user: bool,
        /// Use the system scope
        #[arg(long, global = true, action = clap::ArgAction::SetTrue, conflicts_with = "user")]
        system: bool,
        #[command(subcommand)]
        command: ProfileCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
    /// Install one or more packages
    Install {
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
    },
    /// Upgrade one or more packages from archives
    Upgrade {
        #[arg(value_name = "ARCHIVE", required = true)]
        targets: Vec<String>,
    },
    /// Remove installed software by name, or every store with --all
    Remove {
        /// Software name to remove; `all` here means the software named all
        #[arg(value_name = "NAME")]
        name: Option<String>,
        /// Remove every installed store
        #[arg(long, conflicts_with = "name")]
        all: bool,
    },
    /// List installed software
    #[command(alias = "list")]
    Ls,
    /// Show the installed application for a software name
    Which {
        #[arg(value_name = "SOFTWARE")]
        query: String,
    },
    /// Roll back a software store to an older version
    Rollback {
        #[arg(value_name = "SOFTWARE")]
        target: String,
        #[arg(value_name = "VERSION")]
        version: String,
    },
    /// Remove inactive software
    Clean {
        #[arg(long)]
        yes: bool,
    },
    /// Report health of the Portalis data layout
    Doctor,
    /// Show the current store unit configuration and status
    Config,
    /// List profile generations
    Generations,
    /// Use the previous generation or a specific generation
    Use {
        #[arg(value_name = "GENERATION")]
        generation: Option<u64>,
    },
    /// Delete old profile generations
    Wipe {
        /// Number of recent old generations to keep
        #[arg(value_name = "KEEP", default_value_t = 1)]
        keep: usize,
    },
    /// Repair the current profile generation tree
    Repair,
}
