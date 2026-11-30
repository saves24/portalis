//! Local time stamps for logs, generations and build directories.

/// The local calendar fields for now, or UTC when the zone cannot be read.
fn local_fields() -> libc::tm {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as libc::time_t)
        .unwrap_or(0);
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
    let tm = local_fields();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_keep_their_shapes() {
        let date_time = date_time();
        assert_eq!(date_time.len(), 19, "{date_time}");
        assert!(date_time.as_bytes()[4] == b'-' && date_time.as_bytes()[10] == b' ');
        let compact = compact();
        assert_eq!(compact.len(), 15, "{compact}");
        assert!(compact.as_bytes()[8] == b'-');
    }
}
