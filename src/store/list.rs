//! Lists persisted application stores.

use anyhow::Result;

use super::{layout, runtime_status};
use crate::paths::Paths;

pub(crate) fn list(paths: &Paths) -> Result<()> {
    let entries: Vec<_> = layout::list_active_entries(paths)?
        .into_iter()
        .filter(|entry| !entry.archived)
        .collect();
    if entries.is_empty() {
        say!("no stores");
        return Ok(());
    }
    say!("{:<24} {:<16} {:<12} ENTRY", "SOFTWARE", "VERSION", "HOST");
    let run_records = match runtime_status::run_records(paths) {
        Ok(records) => Some(records),
        Err(error) => {
            crate::util::warn(format_args!("could not read run records: {error:#}"));
            None
        }
    };
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        let host = super::host_status::status(paths, &entry).label();
        say!(
            "{:<24} {:<16} {:<12} {}",
            layout::printable(name),
            layout::printable(&entry.manifest.plan.metadata.version),
            host,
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
