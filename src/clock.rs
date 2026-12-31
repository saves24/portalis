//! Local time stamps for logs, generations and build directories.

/// The local calendar fields for now, or UTC when the zone cannot be read.
fn local_fields() -> libc::tm {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as libc::c_long)
        .unwrap_or(0);
    local_fields_at(seconds)
}

/// The local calendar fields for the given Unix seconds, or UTC when the
/// zone cannot be read.
fn local_fields_at(seconds: libc::c_long) -> libc::tm {
    // Safety: zeroed gives localtime_r and gmtime_r a tm to overwrite.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // Safety: localtime_r reads the pointer to seconds and writes into tm.
    if unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null() {
        // Safety: gmtime_r reads the pointer to seconds and writes into tm.
        if unsafe { libc::gmtime_r(&seconds, &mut tm) }.is_null() {
            tm.tm_year = 70;
            tm.tm_mon = 0;
            tm.tm_mday = 1;
        }
    }
    tm
}

/// `2026-11-28 21:30:05`
pub fn date_time() -> String {
    format_date_time(&local_fields())
}

/// `2026-11-28 21:30:05` for a given Unix timestamp.
pub fn date_time_at(seconds: u64) -> String {
    format_date_time(&local_fields_at(seconds as libc::c_long))
}

fn format_date_time(tm: &libc::tm) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// `20261128-213005`
pub fn compact() -> String {
    let tm = local_fields();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

