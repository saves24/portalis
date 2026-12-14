//! Lists persisted application containers.

use anyhow::Result;

use super::layout;
use crate::paths::Paths;

pub(crate) fn list(paths: &Paths) -> Result<()> {
    let entries = layout::list_entries(paths)?;
    if entries.is_empty() {
        say!("no containers");
        return Ok(());
    }
    say!(
        "{:<32} {:<24} {:<16} {:<8} ENTRY",
        "SELECTOR",
        "SOFTWARE",
        "VERSION",
        "HOST"
    );
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        let host = match &entry.manifest.runtime_capability {
            None => "unknown",
            Some(capability) if capability.host_integration_required() => "pending",
            Some(_) => "none",
        };
        say!(
            "{:<32} {:<24} {:<16} {:<8} {}",
            layout::selector(name, &entry.id),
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
    }
    Ok(())
}
