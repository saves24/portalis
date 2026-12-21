use super::command_requires_root;
use crate::cli::Commands;

#[test]
fn management_commands_require_root() {
    assert!(command_requires_root(Some(&Commands::Install {
        targets: vec!["a.deb".into()]
    })));
    assert!(command_requires_root(Some(&Commands::Upgrade {
        targets: vec!["a.deb".into()]
    })));
    assert!(command_requires_root(Some(&Commands::Remove {
        name: "a".into()
    })));
    assert!(command_requires_root(Some(&Commands::Rollback {
        target: "a".into(),
        version: "1".into()
    })));
    assert!(command_requires_root(Some(&Commands::Clean { yes: true })));
}

#[test]
fn read_only_and_local_commands_do_not_require_root() {
    assert!(!command_requires_root(Some(&Commands::Ls)));
    assert!(!command_requires_root(Some(&Commands::Which {
        query: "a".into()
    })));
    assert!(!command_requires_root(Some(&Commands::Doctor)));
    assert!(!command_requires_root(Some(&Commands::Clean {
        yes: false
    })));
    assert!(!command_requires_root(Some(&Commands::Config)));
    assert!(!command_requires_root(None));
}
