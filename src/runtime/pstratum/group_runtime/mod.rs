//! Application Group runtime served by the pstratum executable.
//!
//! Internal protocol and modules stay separate from pstratum protocol 1; only
//! the program entry point is shared. Modes (subcommands of pstratum):
//!   pstratum broker <group>                      resident per-group broker (systemd)
//!   pstratum join <group> <unit> <target> [args] member launcher (setns + exec)
//!   pstratum control <group> status|stop         root-only management entry

mod broker;
mod launcher;
mod protocol;
mod state;
mod view;

const USAGE: &str = "usage: pstratum broker <group> | pstratum join <group> <unit> <target> [args...] | pstratum control <group> status|stop";

/// Runs one Application Group mode; returns the process exit code.
pub(crate) fn dispatch(args: &[String]) -> anyhow::Result<i32> {
    if args.is_empty() {
        anyhow::bail!("{USAGE}");
    }
    match args[0].as_str() {
        "broker" if args.len() == 2 => broker::run(&args[1]).map(|_| 0),
        "join" if args.len() >= 4 => launcher::run(&args[1], &args[2], &args[3], &args[4..]),
        "control" if args.len() == 3 => protocol::control(&args[1], &args[2]),
        _ => anyhow::bail!("{USAGE}"),
    }
}
