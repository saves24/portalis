#![allow(dead_code)]
#[macro_use]
mod json;
mod software_profile;
mod archive;
mod build;
mod build_types;
mod check;
mod cli;
mod clock;
mod commands;
mod config;
mod container;
mod db;
mod db_edges;
mod db_schema;
mod derive;
mod distro;
mod elf;
mod error;
mod host_abi;
mod install;
mod integrity;
mod landlock;
mod landlock_compat;
mod links;
mod migration;
mod portalisd;
mod paths;
mod policy;
mod proc;
mod query;
mod recipe;
mod resolve;
mod runtime;
mod scrub;
mod sign;
mod stage;
mod steps;
mod tar;
mod util;
mod verify;

use crate::cli::{Cli, Commands, InstallNames, PermissionAction};
use crate::commands::clean_cmd;
use crate::commands::install::{
    install_dispatch, remove_dispatch, upgrade_dispatch, RemoveOptions,
};
use crate::query::{query_cmd, QueryArgs};
use anyhow::{bail, Result};
use clap::Parser;

pub use paths::Paths;
pub(crate) use resolve::ARCH_SEGMENTS;

const BACKUP_RETENTION_DAYS: u64 = 30;

pub fn now() -> String {
    clock::date_time()
}

/// The command-line program name.
pub const COMMAND_NAME: &str = "moirse";

fn main() {
    // a build step that detaches must leave its children below this process
    util::become_subreaper();
    if let Err(err) = run() {
        json::fail(&err);
        eprintln!("{COMMAND_NAME}: {err:#}");
        std::process::exit(1);
    }
}

fn check_listing(cli: &Cli) -> Result<()> {
    let listing = cli.show.is_some()
        || cli.file.is_some()
        || cli.history
        || cli.orphans
        || cli.verify
        || cli.check
        || cli.logs.is_some();
    if cli.command.is_some() && listing {
        bail!(
            "the listing flags (--show, --file, --history, --orphans, --verify, --check, --logs) \
             cannot be combined with a command"
        );
    }
    Ok(())
}

fn query_requested(cli: &Cli) -> bool {
    cli.show.is_some()
        || cli.file.is_some()
        || cli.history
        || cli.orphans
        || cli.verify
        || cli.check
        || cli.logs.is_some()
        || matches!(
            &cli.command,
            Some(Commands::Ls { .. })
                | Some(Commands::Doctor)
                | Some(Commands::Switch { .. })
                | Some(Commands::Which { .. })
        )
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
            bail!("{error}\nthe package database is not readable by this account; run this as root")
        }
        Err(error) => Err(error),
    }
}

fn recover_before_write(db: &mut db::Db, paths: &Paths, discard: bool) -> Result<()> {
    install::recover_before_write(paths, db, discard)?;
    Ok(())
}

fn run_query(args: QueryArgs, paths: &Paths, db: &mut db::Db) -> Result<()> {
    if util::env_flag("PORTALIS_APPLY_PENDING") {
        install::activate_pending(db, paths)?;
        crate::json::done(serde_json::json!({ "kind": "activation" }));
        return Ok(());
    }
    query_cmd(paths, db, args)?;
    crate::json::done(serde_json::json!({ "kind": "query" }));
    Ok(())
}

fn dispatch(command: Commands, paths: &Paths, db: &mut db::Db) -> Result<()> {
    match command {
        Commands::Install {
            targets,
            container,
            name,
            version,
        } => {
            let names = InstallNames { name, version };
            install_dispatch(targets, container, &names, paths, db)?;
        }
        Commands::Upgrade {
            targets,
            container,
            name,
            version,
        } => {
            let names = InstallNames { name, version };
            upgrade_dispatch(targets, container, &names, paths, db)?;
        }
        Commands::Remove {
            name,
            purge,
            pending_only,
            force,
            container,
        } => {
            remove_dispatch(
                name,
                &RemoveOptions {
                    purge,
                    pending_only,
                    force,
                    container,
                },
                paths,
                db,
            )?;
        }
        Commands::Ls { container } => {
            if container {
                crate::container::list::list(paths)?;
            } else {
                query_cmd(
                    paths,
                    db,
                    QueryArgs {
                        show: None,
                        file: None,
                        history: false,
                        orphans: false,
                        verify: false,
                        check: false,
                        logs: None,
                        tail: None,
                    },
                )?;
            }
        }
        Commands::Rollback {
            target,
            version,
            container,
        } => {
            if container {
                let Some(version) = version else {
                    bail!("rollback --container needs a version");
                };
                let selector =
                    crate::container::switch::rollback_version(paths, &target, &version)?;
                say!("switched {selector}");
            } else if let Some(version) = version {
                install::ensure_index(db, paths)?;
                install::rollback_version(&target, &version, db, paths)?;
            } else {
                let id: i64 = target
                    .parse()
                    .map_err(|_| anyhow::anyhow!("generation must be a number: {target}"))?;
                install::ensure_index(db, paths)?;
                install::rollback(id, db, paths)?;
            }
        }
        Commands::Clean {
            logs,
            store,
            backups,
            yes,
            container: _,
        } => {
            clean_cmd(paths, db, logs, store, backups, yes)?;
        }
        Commands::Doctor => {
            crate::commands::doctor(paths)?;
        }
        Commands::LandlockExec { .. } => {
            bail!("the internal Landlock command cannot run through dispatch")
        }
        Commands::Config { .. } => {
            bail!("config commands run before the package database is opened")
        }
        Commands::Switch { .. }
        | Commands::Which {
            container: true, ..
        }
        | Commands::Permissions { .. } => {
            bail!("container selection commands run before the package database is opened")
        }
        Commands::Which {
            container: false,
            query,
        } => {
            crate::query::which_host(paths, db, &query)?;
        }
    }
    Ok(())
}

fn permission_request(action: &PermissionAction) -> crate::container::permissions::Request<'_> {
    use crate::container::permissions::Request;
    match action {
        PermissionAction::List { all, selectors } => Request::List {
            all: *all,
            selectors,
        },
        PermissionAction::Category {
            category,
            state,
            selectors,
        } => Request::Category {
            category,
            state,
            selectors,
        },
        PermissionAction::Allow {
            permission,
            selectors,
        } => Request::Allow {
            permission,
            selectors,
        },
        PermissionAction::Deny {
            permission,
            selectors,
        } => Request::Deny {
            permission,
            selectors,
        },
        PermissionAction::Reset { selectors } => Request::Reset { selectors },
        PermissionAction::Path {
            mode,
            path,
            selectors,
        } => Request::Path {
            mode,
            path,
            selectors,
        },
        PermissionAction::Unpath { path, selectors } => Request::Unpath { path, selectors },
        PermissionAction::HostPath { path, selectors } => Request::HostPath { path, selectors },
        PermissionAction::UnhostPath { path, selectors } => Request::UnhostPath { path, selectors },
        PermissionAction::Device {
            mode,
            path,
            selectors,
        } => Request::Device {
            mode,
            path,
            selectors,
        },
        PermissionAction::Undevice { path, selectors } => Request::Undevice { path, selectors },
    }
}

fn warn_runtime_reconcile(paths: &Paths) {
    for warning in crate::container::runtime_policy::reconcile(paths) {
        crate::util::warn(format_args!("{warning}"));
    }
}

fn dispatch_container_command(command: Option<&Commands>, paths: &Paths) -> Result<bool> {
    match command {
        Some(Commands::Switch {
            container,
            selector,
        }) => {
            if !container {
                bail!("switch requires --container");
            }
            let _lock = util::lock_state(paths)?;
            crate::container::remove::recover_pending(paths)?;
            let selector = crate::container::switch::switch(paths, selector)?;
            say!("container {selector}");
            warn_runtime_reconcile(paths);
            Ok(true)
        }
        Some(Commands::Which {
            container: true,
            query,
        }) => {
            for line in crate::container::switch::which(paths, query)? {
                say!("{line}");
            }
            Ok(true)
        }
        Some(Commands::Permissions { action }) => {
            let read_only = matches!(action, PermissionAction::List { .. });
            let _lock = if read_only {
                None
            } else {
                Some(util::lock_state(paths)?)
            };
            if !read_only {
                crate::container::remove::recover_pending(paths)?;
            }
            crate::container::permissions::manage(paths, permission_request(action))?;
            Ok(true)
        }
        Some(Commands::Ls { container: true }) => {
            crate::container::list::list(paths)?;
            Ok(true)
        }
        Some(Commands::Clean {
            logs,
            store,
            backups,
            yes,
            container: true,
        }) => {
            if *logs || *store || *backups {
                bail!("--container does not combine with --logs, --store or --backups");
            }
            if *yes {
                paths.require_initialized()?;
                let _lock = util::lock_state(paths)?;
                crate::container::remove::recover_pending(paths)?;
            }
            crate::container::clean::clean(paths, *yes)?;
            Ok(true)
        }
        Some(Commands::Install {
            targets,
            container: true,
            ..
        }) => {
            // Source-built containers still need the package database to
            // resolve dependencies; prebuilt formats do not.
            if !targets.iter().all(|target| {
                crate::commands::install::is_container_archive(std::path::Path::new(
                    target.as_str(),
                ))
            }) {
                return Ok(false);
            }
            if crate::cli::install_flags().dry_run {
                bail!("--dry-run is not supported with --container");
            }
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::container::remove::recover_pending(paths)?;
            crate::commands::install::install_container_archives(paths, targets.clone())?;
            warn_runtime_reconcile(paths);
            Ok(true)
        }
        Some(Commands::Upgrade {
            targets,
            container: true,
            ..
        }) => {
            if !targets.iter().all(|target| {
                crate::commands::install::is_container_archive(std::path::Path::new(
                    target.as_str(),
                ))
            }) {
                return Ok(false);
            }
            if crate::cli::install_flags().dry_run {
                bail!("--dry-run is not supported with --container");
            }
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::container::remove::recover_pending(paths)?;
            crate::commands::install::upgrade_container_archives(paths, targets.clone())?;
            warn_runtime_reconcile(paths);
            Ok(true)
        }
        Some(Commands::Rollback {
            target,
            version,
            container: true,
        }) => {
            let Some(version) = version else {
                bail!("rollback --container needs a version");
            };
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::container::remove::recover_pending(paths)?;
            let selector = crate::container::switch::rollback_version(paths, target, version)?;
            say!("switched {selector}");
            warn_runtime_reconcile(paths);
            Ok(true)
        }
        Some(Commands::Remove {
            name,
            purge,
            pending_only,
            force,
            container: true,
        }) => {
            let options = RemoveOptions {
                purge: *purge,
                pending_only: *pending_only,
                force: *force,
                container: true,
            };
            paths.require_initialized()?;
            let _lock = util::lock_state(paths)?;
            crate::container::remove::recover_pending(paths)?;
            crate::commands::install::container_remove(name, &options, paths)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    util::set_quiet(cli.quiet);
    util::report_security_overrides();
    json::enable(util::env_flag("PORTALIS_JSON"));
    if cli.version_probe {
        println!("{} {}", COMMAND_NAME, env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if cli.version {
        println!("{} {}", COMMAND_NAME, env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if let Some(Commands::LandlockExec {
        root,
        package,
        target,
        args,
    }) = &cli.command
    {
        return crate::landlock_compat::exec(root, package, target, args);
    }
    let paths = Paths::new();
    paths.validate()?;
    let dry_run = crate::cli::install_flags().dry_run;
    let clean_preview = matches!(&cli.command, Some(Commands::Clean { yes: false, .. }));
    let read_only = query_requested(&cli) || cli.command.is_none() || clean_preview || dry_run;
    let migration_needed = crate::migration::needs_migration(&paths)?;
    let migrating_write = migration_needed
        && !read_only
        && !matches!(cli.command, Some(Commands::Config { .. }))
        && cli.logs.is_none()
        && !cli.check;
    // Data-root creation belongs to portalisd. A legacy layout is migrated by
    // a write command before the new root has its initialization markers.
    if !migrating_write {
        paths.require_initialized()?;
    }
    check_listing(&cli)?;
    if util::env_flag("PORTALIS_DRY_RUN") {
        match cli.command.as_ref() {
            Some(Commands::Install { .. }) | Some(Commands::Upgrade { .. }) => {}
            _ => bail!("PORTALIS_DRY_RUN is only supported for install and upgrade"),
        }
    }
    if util::env_flag("PORTALIS_APPLY_PENDING") && query_requested(&cli) {
        bail!(
            "PORTALIS_APPLY_PENDING cannot be combined with query flags or commands; \
             run the query without that variable"
        );
    }
    if cli.discard_recovery && query_requested(&cli) {
        bail!("--discard-recovery cannot be combined with query flags or commands");
    }
    if cli.discard_recovery {
        let supported = cli.command.is_none()
            || matches!(
                cli.command.as_ref(),
                Some(Commands::Install {
                    container: false,
                    ..
                }) | Some(Commands::Upgrade {
                    container: false,
                    ..
                }) | Some(Commands::Remove {
                    container: false,
                    ..
                }) | Some(Commands::Rollback {
                    container: false,
                    ..
                })
            );
        if !supported {
            bail!("--discard-recovery cannot be combined with this command");
        }
    }
    if let Some(Commands::Config { action }) = &cli.command {
        return crate::config::run(action);
    }
    if cli.discard_recovery && matches!(&cli.command, Some(Commands::Clean { .. })) {
        bail!("--discard-recovery cannot be combined with clean");
    }
    // These two reads do not use the database or the live tree; keep them
    // available while a migration is pending or the database is unreadable.
    if cli.check {
        return query::check_recipes(&paths);
    }
    if let Some(name) = cli.logs.as_deref() {
        return query::print_logs(&paths, name, cli.tail);
    }
    if dispatch_container_command(cli.command.as_ref(), &paths)? {
        json::done(serde_json::json!({ "kind": "container" }));
        return Ok(());
    }
    if migration_needed {
        if dry_run {
            bail!("dry-run cannot migrate legacy Portalis data; run a write command first");
        }
        if read_only {
            bail!(
                "legacy Portalis data must be migrated by a write command first; \
                 run `moirse install` or `moirse upgrade` before a read-only command"
            );
        }
        if crate::migration::migrate(&paths)?.moved {
            say!("migrated Portalis data to {}", paths.data_root().display());
        }
    }
    if matches!(&cli.command, Some(Commands::Doctor)) {
        crate::commands::doctor(&paths)?;
        crate::json::done(serde_json::json!({ "kind": "doctor" }));
        return Ok(());
    }
    if cli.discard_recovery && clean_preview {
        bail!("--discard-recovery cannot be combined with a clean preview");
    }
    let list_command = matches!(&cli.command, Some(Commands::Ls { .. }));
    let which_command = matches!(
        &cli.command,
        Some(Commands::Which {
            container: false,
            ..
        })
    );
    let reading =
        (dry_run || cli.command.is_none() || clean_preview || list_command || which_command)
            && !util::env_flag("PORTALIS_APPLY_PENDING")
            && !cli.discard_recovery;
    let db_present = match paths.db_file().try_exists() {
        Ok(present) => present,
        Err(error) => bail!("cannot inspect {}: {error}", paths.db_file().display()),
    };
    if reading && !db_present {
        if clean_preview {
            say!("nothing  to clean");
            return Ok(());
        }
        if cli.check {
            return query::check_recipes(&paths);
        }
        if let Some(name) = cli.logs.as_deref() {
            return query::print_logs(&paths, name, cli.tail);
        }
        if cli.verify {
            // Container manifests are independent of the host package
            // database. A container-only root still has files worth checking.
            let problems = crate::container::verify::verify(&paths)?;
            if problems != 0 {
                anyhow::bail!("{problems} problems found");
            }
            say!("verified 0 packages: clean");
            return Ok(());
        }
        let plain_list =
            cli.show.is_none() && cli.file.is_none() && !cli.history && !cli.orphans && !cli.verify;
        if which_command {
            bail!("there is no package database yet; install something first");
        }
        if list_command || (cli.command.is_none() && plain_list) {
            say!("no package database yet");
            return Ok(());
        }
    }
    if !reading {
        paths.require_initialized()?;
    }
    // The write connection migrates the schema; the lock is taken first.
    let _lock = if reading {
        None
    } else {
        Some(util::lock_state(&paths)?)
    };
    if !reading {
        crate::container::remove::recover_pending(&paths)?;
    }
    let mut db = open_database(&paths, reading)?;
    if !reading {
        recover_before_write(&mut db, &paths, cli.discard_recovery)?;
    }
    let reconcile = matches!(
        &cli.command,
        Some(Commands::Install { .. })
            | Some(Commands::Upgrade { .. })
            | Some(Commands::Rollback { .. })
            | Some(Commands::Switch { .. })
    );
    let command = cli.command;
    let result = match command {
        Some(command) => dispatch(command, &paths, &mut db),
        None => run_query(
            QueryArgs {
                show: cli.show.clone(),
                file: cli.file.clone(),
                history: cli.history,
                orphans: cli.orphans,
                verify: cli.verify,
                check: cli.check,
                logs: cli.logs.clone(),
                tail: cli.tail,
            },
            &paths,
            &mut db,
        ),
    };
    if result.is_ok() && reconcile {
        warn_runtime_reconcile(&paths);
    }
    result
}

#[cfg(test)]
mod target_tests {
    use super::*;
    use crate::resolve::version_from_file;

    #[test]
    fn versions_are_parsed_from_archive_names() {
        assert_eq!(
            version_from_file("ffmpeg-9.0.3.tar.xz", "ffmpeg"),
            Some("9.0.3".into())
        );
        assert_eq!(
            version_from_file("gtk3-3.24.52.tar.bz2", "gtk3"),
            Some("3.24.52".into())
        );
        assert_eq!(
            version_from_file("okpkg-1.0-x86_64.tar", "okpkg"),
            Some("1.0".into())
        );
        assert_eq!(
            version_from_file("noarch-tool-2.0-any.tar.gz", "noarch-tool"),
            Some("2.0".into())
        );
        assert_eq!(version_from_file("ffmpeg.tar.xz", "ffmpeg"), None);
        assert_eq!(version_from_file("other-1.0.tar.gz", "ffmpeg"), None);
    }

    #[test]
    fn orphans_are_reported_by_category() {
        let root = std::env::temp_dir().join(format!("portalis-orphans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("portalis/db")).unwrap();
        let paths = Paths::at(root.clone());
        let db = db::Db::open(&paths, db::Access::Write).unwrap();

        let keep = paths.store().join("keep-1.0-aaaa");
        let orphan = paths.store().join("z-orphan-1.0-bbbb");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::create_dir_all(paths.store().join("a-orphan-1.0-cccc")).unwrap();
        db.conn()
            .execute(
                "INSERT INTO packages (name, version, store_path, recipe_sha256, \
                 manifest_digest, installed_at, build_log) VALUES \
                 ('keep', '1.0', ?1, 'x', 'y', 'now', 'log'), \
                 ('gone', '1.0', '/nonexistent/gone-1.0-cccc', 'x', 'y', 'now', 'log')",
                rusqlite::params![keep.to_string_lossy().to_string()],
            )
            .unwrap();
        db.insert_file(
            "keep",
            &recipe::ManifestFile {
                path: "/usr/bin/keep".to_string(),
                sha256: "0".repeat(64),
                mode: 0o644,
                link: None,
            },
            "/nonexistent/store/file",
        )
        .unwrap();

        let orphaned = query::find_orphans(&paths, &db).unwrap();
        assert_eq!(
            orphaned.stores,
            vec![paths.store().join("a-orphan-1.0-cccc"), orphan],
            "orphans are sorted and referenced stores are not listed"
        );
        assert_eq!(orphaned.missing, vec!["gone".to_string()]);
        assert_eq!(orphaned.dangling.len(), 1);
        assert_eq!(orphaned.dangling[0].1, "/usr/bin/keep");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn finds_dependency_cycles() {
        let mut graph = std::collections::BTreeMap::new();
        graph.insert("a".to_string(), vec!["b".to_string()]);
        graph.insert("b".to_string(), vec!["a".to_string()]);
        graph.insert("c".to_string(), vec!["a".to_string()]);
        graph.insert("d".to_string(), Vec::new());
        assert_eq!(
            crate::resolve::find_cycle(&graph, "a"),
            Some(vec!["a".to_string(), "b".to_string(), "a".to_string()])
        );
        assert!(crate::resolve::find_cycle(&graph, "d").is_none());
        assert!(crate::resolve::find_cycle(&graph, "c").is_some());
    }

    #[test]
    fn stale_build_dirs_skips_state_files_and_other_directories() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::at(root.path());
        std::fs::create_dir_all(paths.state_dir().join("build-AB12CD")).unwrap();
        std::fs::create_dir_all(paths.backup_root()).unwrap();
        std::fs::write(paths.state_dir().join("build-not-a-dir"), b"x").unwrap();

        let stale = crate::commands::stale_build_dirs(&paths).unwrap();

        assert_eq!(stale.len(), 1);
        assert!(stale[0].ends_with("build-AB12CD"));
    }

    #[test]
    fn stale_build_logs_keep_the_retention_count_per_package() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::at(root.path());
        paths.ensure_layout().unwrap();
        let db = db::Db::open(&paths, db::Access::Write).unwrap();
        std::fs::write(
            paths.recipes().join("alpha.port"),
            format!(
                "package.name = alpha\npackage.version = 1.0\n\
                 source.file = alpha-1.0.tar.xz\nsource.sha256 = {}\n\
                 build.system = custom\ninstall.prefix = /usr\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let total = util::BUILD_LOGS_PER_PACKAGE + 5;
        let now = std::time::SystemTime::now();
        for index in 0..total {
            let path = paths.logs().join(format!("alpha-1.0-{index:04}.log"));
            std::fs::write(&path, b"portalis build alpha 1.0\n").unwrap();
            let stamp = now - std::time::Duration::from_secs((total - index) as u64);
            let times = std::fs::FileTimes::new().set_modified(stamp);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(times)
                .unwrap();
        }
        std::fs::write(paths.logs().join("unrelated.log"), b"x").unwrap();
        // a package whose name extends this one keeps its own logs
        std::fs::write(
            paths.logs().join("alpha-tools-2.0-0001.log"),
            b"portalis build alpha-tools 2.0\n",
        )
        .unwrap();

        let stale = crate::commands::stale_build_logs(&paths, &db).unwrap();

        assert_eq!(stale.len(), 5);
        for index in 0..5 {
            assert!(
                stale
                    .iter()
                    .any(|path| path.ends_with(format!("alpha-1.0-{index:04}.log"))),
                "expected alpha-1.0-{index:04}.log to be pruned"
            );
        }
        assert!(!stale.iter().any(|path| path.ends_with("unrelated.log")));
        assert!(!stale
            .iter()
            .any(|path| path.ends_with("alpha-tools-2.0-0001.log")));
    }
}
