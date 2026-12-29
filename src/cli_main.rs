use crate::cli::{Cli, Commands, ProfileCommand};
use crate::commands::install::{install_dispatch, upgrade_dispatch};
use crate::paths::Paths;
use crate::{db, json, util, COMMAND_NAME};
use anyhow::{bail, Result};
use clap::Parser;

pub fn main() {
    let cli = Cli::parse();
    if matches!(&cli.command, Some(Commands::Daemon)) {
        if let Err(err) = crate::portalisd::daemon::run() {
            eprintln!("portalisd: {err:#}");
            std::process::exit(1);
        }
        return;
    }
    // a build step that detaches must leave its children below this process
    util::become_subreaper();
    if let Err(err) = run(cli) {
        json::fail(&err);
        eprintln!("{COMMAND_NAME}: {err:#}");
        std::process::exit(1);
    }
}

fn open_database(paths: &Paths, reading: bool) -> Result<db::Db> {
    match db::Db::open(
        paths,
        if reading {
            db::Access::Read
        } else {
            db::Access::Write
        },
    ) {
        Ok(db) => Ok(db),
        // a database that exists but cannot be opened is a permission problem;
        // one that is missing is simply a fresh system
        Err(error)
            if reading
                && paths.db_file().exists()
                && error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                        .unwrap_or(false)
                }) =>
        {
            if paths.is_user() {
                bail!("{error}\nthe user package database is not readable by this account")
            }
            bail!("{error}\nthe package database is not readable by this account; run this as root")
        }
        Err(error) => Err(error),
    }
}

fn dispatch(
    command: ProfileCommand,
    paths: &Paths,
    db: &mut db::Db,
    _lock: &crate::util::WriteLock,
) -> Result<()> {
    match command {
        ProfileCommand::Install { targets } => install_dispatch(targets, paths, db, _lock),
        ProfileCommand::Upgrade { targets } => upgrade_dispatch(targets, paths, db, _lock),
        _ => bail!("unsupported command"),
    }
}

fn dispatch_store_command(command: Option<&Commands>, paths: &Paths) -> Result<bool> {
    let Some(Commands::Profile { command }) = command else {
        return Ok(false);
    };
    match command {
        ProfileCommand::Which { query } => {
            for line in crate::store::switch::which(paths, query)? {
                say!("{line}");
            }
            Ok(true)
        }
        ProfileCommand::Rollback { target, version } => {
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            let _selector = crate::store::switch::rollback_version(paths, target, version, &_lock)?;
            say!("rolled back {target} to {version}");
            Ok(true)
        }
        ProfileCommand::Ls => {
            crate::store::list::list(paths)?;
            Ok(true)
        }
        ProfileCommand::Clean { yes } => {
            let lock = if *yes {
                paths.require_initialized()?;
                Some(util::lock_state(paths)?)
            } else {
                None
            };
            if let Some(lock) = lock.as_ref() {
                crate::install::recover_before_write(paths, lock)?;
            }
            crate::store::clean::clean(paths, *yes, lock.as_ref())?;
            Ok(true)
        }
        ProfileCommand::Export { .. } => {
            bail!("bundle export is disabled: the bundle feature is not complete")
        }
        ProfileCommand::Import { .. } => {
            bail!("bundle import is disabled: the bundle feature is not complete")
        }
        ProfileCommand::Install { targets } => {
            if !targets.iter().all(|target| {
                crate::commands::install::is_store_archive(std::path::Path::new(target.as_str()))
            }) {
                return Ok(false);
            }
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::install::install_store_archives(paths, targets.clone(), &_lock)?;
            Ok(true)
        }
        ProfileCommand::Upgrade { targets } => {
            if !targets.iter().all(|target| {
                crate::commands::install::is_store_archive(std::path::Path::new(target.as_str()))
            }) {
                return Ok(false);
            }
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::install::upgrade_store_archives(paths, targets.clone(), &_lock)?;
            Ok(true)
        }
        ProfileCommand::Remove { name, all } => {
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::install::store_remove(name.as_deref(), *all, paths, &_lock)?;
            Ok(true)
        }
        ProfileCommand::Generations => {
            crate::commands::profile::generations(paths)?;
            Ok(true)
        }
        ProfileCommand::Use { generation } => {
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::profile::use_generation(paths, *generation, &_lock)?;
            Ok(true)
        }
        ProfileCommand::Wipe { keep } => {
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::profile::wipe(paths, *keep, &_lock)?;
            Ok(true)
        }
        ProfileCommand::Repair { runtime_only } => {
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::install::recover_before_write(paths, &_lock)?;
            crate::commands::profile::repair(paths, &_lock, *runtime_only)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn command_profile(command: Option<&Commands>) -> Option<&ProfileCommand> {
    match command {
        Some(Commands::Profile { command }) => Some(command),
        _ => None,
    }
}

fn user_command_writes(command: Option<&Commands>) -> bool {
    match command_profile(command) {
        Some(
            ProfileCommand::Install { .. }
            | ProfileCommand::Upgrade { .. }
            | ProfileCommand::Import { .. }
            | ProfileCommand::Remove { .. }
            | ProfileCommand::Rollback { .. }
            | ProfileCommand::Use { .. }
            | ProfileCommand::Wipe { .. }
            | ProfileCommand::Repair { .. },
        ) => true,
        Some(ProfileCommand::Clean { yes }) => *yes,
        _ => false,
    }
}

fn command_requires_root(command: Option<&Commands>) -> bool {
    user_command_writes(command)
}

fn run(cli: Cli) -> Result<()> {
    util::set_quiet(cli.quiet);
    if cli.version_probe {
        println!("{} {}", COMMAND_NAME, env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if cli.version {
        println!("{} {}", COMMAND_NAME, env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let paths = Paths::detect()?;
    paths.validate()?;
    // bundle feature is unfinished: the commands stay hidden and disabled for
    // now, but the internal bundle implementation is kept for later reuse
    match command_profile(cli.command.as_ref()) {
        Some(ProfileCommand::Export { .. }) => {
            bail!("bundle export is disabled: the bundle feature is not complete")
        }
        Some(ProfileCommand::Import { .. }) => {
            bail!("bundle import is disabled: the bundle feature is not complete")
        }
        Some(ProfileCommand::Install { targets })
            if targets.iter().any(|target| {
                target.ends_with(".portalis-bundle")
                    || crate::bundle::is_bundle_archive(std::path::Path::new(target))
            }) =>
        {
            bail!("bundle import is disabled: the bundle feature is not complete")
        }
        _ => {}
    }
    if paths.is_user() {
        say!("user scope ({})", paths.display_root().display());
        if user_command_writes(cli.command.as_ref()) && !paths.is_initialized() {
            paths.initialize_user_scope()?;
        }
    } else {
        say!("system scope ({})", paths.root.display());
        if command_requires_root(cli.command.as_ref()) && !util::is_root() {
            bail!("this command requires root privileges; run it with sudo");
        }
        paths.require_initialized()?;
    }
    if matches!(
        command_profile(cli.command.as_ref()),
        Some(ProfileCommand::Config)
    ) {
        return crate::commands::config(&paths);
    }
    if dispatch_store_command(cli.command.as_ref(), &paths)? {
        json::done(serde_json::json!({ "kind": "store" }));
        return Ok(());
    }
    if matches!(
        command_profile(cli.command.as_ref()),
        Some(ProfileCommand::Doctor)
    ) {
        crate::commands::doctor(&paths)?;
        json::done(serde_json::json!({ "kind": "doctor" }));
        return Ok(());
    }
    let Some(Commands::Profile { command }) = cli.command else {
        bail!("a command is required");
    };
    let _lock = util::lock_state(&paths)?;
    crate::install::recover_before_write(&paths, &_lock)?;
    let mut db = open_database(&paths, false)?;
    dispatch(command, &paths, &mut db, &_lock)
}
