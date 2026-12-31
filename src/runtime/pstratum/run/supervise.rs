use crate::protocol;
use crate::record;
use crate::PENDING_SIGNAL;
use anyhow::Result;
use std::path::Path;

pub(super) fn supervise_child(
    root: &Path,
    target: &str,
    child_pid: u32,
    protections: Vec<String>,
) -> Result<i32> {
    let starttime = protocol::proc_starttime(child_pid).unwrap_or_default();
    let uid = unsafe { libc::getuid() } as u32;
    let gid = unsafe { libc::getgid() } as u32;
    let mut record = record::new_run_record(
        root,
        target,
        std::process::id(),
        child_pid,
        starttime,
        uid,
        gid,
    );
    record.protections = protections;
    if let Err(error) = record::write_run_record(root, &record) {
        warn(format_args!("cannot write initial run record: {error}"));
    }

    let mut status: libc::c_int = 0;
    loop {
        let waited = unsafe {
            libc::waitpid(
                child_pid as i32,
                &mut status,
                libc::WUNTRACED | libc::WCONTINUED,
            )
        };
        if waited == child_pid as i32 {
            if libc::WIFSTOPPED(status) {
                let signal = libc::WSTOPSIG(status);
                record.state = "stopped".into();
                record.reason = Some(format!("stopped by signal SIG{signal}"));
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(root, &record) {
                    warn(format_args!("cannot write stopped run record: {error}"));
                }
                continue;
            }
            if libc::WIFCONTINUED(status) {
                record.state = "running".into();
                record.reason = None;
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(root, &record) {
                    warn(format_args!("cannot write running run record: {error}"));
                }
                continue;
            }
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                if code == 0 {
                    record.state = "exited".into();
                    record.exit_code = Some(0);
                    record.signal = None;
                    record.reason = None;
                } else {
                    record.state = "failed".into();
                    record.exit_code = Some(code);
                    record.signal = None;
                    record.reason = Some(format!("exit code {code}"));
                }
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(root, &record) {
                    warn(format_args!("cannot write exited run record: {error}"));
                }
                return Ok(code);
            }
            if libc::WIFSIGNALED(status) {
                let signal = libc::WTERMSIG(status);
                record.state = "failed".into();
                record.exit_code = None;
                record.signal = Some(signal);
                record.reason = Some(format!("killed by signal {signal}"));
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(root, &record) {
                    warn(format_args!("cannot write failed run record: {error}"));
                }
                unsafe {
                    libc::signal(signal, libc::SIG_DFL);
                    libc::raise(signal);
                }
                return Ok(128 + signal);
            }
            record.state = "failed".into();
            record.reason = Some(format!("unexpected wait status {status}"));
            record.updated_at_ms = protocol::now_ms();
            if let Err(error) = record::write_run_record(root, &record) {
                warn(format_args!("cannot write failed run record: {error}"));
            }
            return Ok(1);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINTR) {
            let pending = PENDING_SIGNAL.swap(0, std::sync::atomic::Ordering::Relaxed);
            if pending != 0 && unsafe { libc::kill(child_pid as i32, 0) } == 0 {
                unsafe { libc::kill(child_pid as i32, pending) };
            }
            continue;
        }
        record.state = "failed".into();
        record.reason = Some(format!("waitpid failed: {error}"));
        record.updated_at_ms = protocol::now_ms();
        if let Err(write_error) = record::write_run_record(root, &record) {
            warn(format_args!("cannot write failed run record: {write_error}"));
        }
        return Err(anyhow::anyhow!(
            "waiting for child process {child_pid}: {error}"
        ));
    }
}
fn warn(message: std::fmt::Arguments<'_>) {
    eprintln!("pstratum: warning: {message}");
}

