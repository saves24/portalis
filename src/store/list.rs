//! Lists persisted application stores.

use anyhow::Result;

use super::{layout, runtime_status};
use crate::paths::Paths;

pub(crate) fn list(paths: &Paths) -> Result<()> {
    let entries = layout::list_active_entries(paths)?;
    if entries.is_empty() {
        say!("no stores");
        return Ok(());
    }
    say!("{:<24} {:<16} {:<12} ENTRY", "SOFTWARE", "VERSION", "STATE");
    let active_ids = match crate::profile::active_store_ids(paths) {
        Ok(ids) => ids,
        Err(error) => {
            crate::util::warn(format_args!(
                "could not read active profile members: {error:#}"
            ));
            std::collections::BTreeSet::new()
        }
    };
    let run_records = match runtime_status::run_records(paths) {
        Ok(records) => Some(records),
        Err(error) => {
            crate::util::warn(format_args!("could not read run records: {error:#}"));
            None
        }
    };
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        let state = if active_ids.contains(&entry.id) {
            "active"
        } else {
            "inactive"
        };
        say!(
            "{:<24} {:<16} {:<12} {}",
            layout::printable(name),
            layout::printable(&entry.manifest.plan.metadata.version),
            state,
            layout::printable(&{
                let commands = layout::launcher_commands(&entry.manifest);
                match commands.len() {
                    0 => String::new(),
                    1 => commands[0].clone(),
                    count => format!("{count} commands"),
                }
            })
        );
        if let Some(records) = &run_records {
            if let Some(record) = runtime_status::latest_for_store(records, &entry.path) {
                say!("  runtime  {}", runtime_status::summary(record));
            }
        }
    }
    Ok(())
}
