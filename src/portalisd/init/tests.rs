use super::*;

#[test]
fn initialization_is_one_time_and_recovers_after_root_deletion() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    assert_eq!(
        initialize(&paths).expect("first init"),
        InitOutcome::Initialized
    );
    assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
    assert!(paths.etc().join(EXTERNAL_MARKER).is_file());
    assert_eq!(
        initialize(&paths).expect("second init"),
        InitOutcome::AlreadyInitialized
    );

    std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
    assert_eq!(
        initialize(&paths).expect("recovery init"),
        InitOutcome::RecoveredEmptyLayout
    );
    assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
    assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
}

#[test]
fn maintenance_recovers_only_a_missing_root_with_the_external_marker() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    assert_eq!(
        initialize(&paths).expect("first init"),
        InitOutcome::Initialized
    );
    std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
    assert_eq!(
        recover_missing_root(&paths)
            .expect("maintenance")
            .map(|outcome| outcome.as_str()),
        Some("recovered-empty-layout")
    );
    assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
    assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
    assert_eq!(
        recover_missing_root(&paths).expect("second maintenance"),
        None
    );
}

#[test]
fn initialize_resumes_an_interrupted_first_initialization() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    paths.ensure_data_root().expect("root");
    write_marker(&paths.data_root().join(INITIALIZING_MARKER)).expect("in-progress marker");
    assert_eq!(
        initialize(&paths).expect("resume"),
        InitOutcome::Initialized
    );
    assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
    assert!(paths.etc().join(EXTERNAL_MARKER).is_file());
    assert!(!paths.data_root().join(INITIALIZING_MARKER).exists());
}

#[test]
fn initialize_resumes_an_interrupted_recovery() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    std::fs::remove_dir_all(paths.data_root()).expect("remove root");
    paths.ensure_data_root().expect("new root");
    write_marker(&paths.data_root().join(INITIALIZING_MARKER)).expect("in-progress marker");
    assert_eq!(
        initialize(&paths).expect("resume recovery"),
        InitOutcome::RecoveredEmptyLayout
    );
    assert!(paths.data_root().join(NEEDS_REINSTALL).is_file());
    assert!(paths.data_root().join(INTERNAL_MARKER).is_file());
}

#[test]
fn initialize_does_not_touch_an_unknown_root() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    std::fs::create_dir_all(paths.data_root()).expect("root");
    std::fs::write(paths.data_root().join("user-data"), b"keep").expect("user data");
    assert_eq!(
        initialize(&paths).expect("unknown root"),
        InitOutcome::AttentionRequired
    );
    assert_eq!(
        std::fs::read(paths.data_root().join("user-data")).expect("still there"),
        b"keep"
    );
    assert!(!paths.data_root().join(INTERNAL_MARKER).exists());
}

#[test]
fn maintenance_does_not_rebuild_without_the_external_marker() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    std::fs::remove_dir_all(paths.data_root()).expect("remove data root");
    std::fs::remove_file(paths.etc().join(EXTERNAL_MARKER)).expect("remove external marker");
    assert_eq!(recover_missing_root(&paths).expect("maintenance"), None);
}

#[test]
fn initialize_migrates_missing_tables_in_an_existing_database() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    {
        let conn = rusqlite::Connection::open(paths.db_file()).expect("database");
        conn.execute_batch("DROP TABLE commands;")
            .expect("drop table");
    }
    assert_eq!(
        initialize(&paths).expect("migrate existing database"),
        InitOutcome::AlreadyInitialized
    );
    let conn = rusqlite::Connection::open(paths.db_file()).expect("database");
    let found: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'commands'",
            [],
            |row| row.get(0),
        )
        .expect("schema query");
    assert_eq!(found, 1);
}

#[test]
fn verify_rejects_a_missing_internal_marker() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    std::fs::remove_file(paths.data_root().join(INTERNAL_MARKER)).expect("remove internal marker");
    let error = verify_required_layout(&paths).expect_err("marker must be required");
    assert!(format!("{error:#}").contains("internal initialization marker"));
}

#[test]
fn initialize_rejects_an_empty_existing_database() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    std::fs::write(paths.db_file(), b"").expect("empty database");
    let error = initialize(&paths).expect_err("damage must not be reinitialized");
    assert!(format!("{error:#}").contains("Portalis schema"));
}

#[test]
fn verify_rejects_an_empty_database() {
    let work = tempfile::tempdir().expect("tempdir");
    let paths = Paths::at(work.path());
    initialize(&paths).expect("first init");
    std::fs::write(paths.db_file(), b"").expect("empty database");
    let error = verify_required_layout(&paths).expect_err("empty database must fail");
    assert!(format!("{error:#}").contains("database schema"));
}
