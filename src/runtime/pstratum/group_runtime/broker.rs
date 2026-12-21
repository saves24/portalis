//! Per-group resident broker: registration, pending/member tracking, view
//! lifecycle, draining and idle cleanup.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::protocol::{
    broker_socket, control_socket, read_current_snapshot, runtime_dir, state_path, validate_group,
    validate_unit, CLEANUP_DELAY_MS, PENDING_TIMEOUT_MS, STORES_ROOT,
};
use super::state::{
    boot_id, cgroup_matches_unit, cgroup_namespace_users, mnt_inode_of, now_ms, ns_inode_self,
    parse_state, proc_alive, read_cgroup_of, read_starttime, write_state, Pending, RtMember, State,
};
use super::view::{mount_group_view, unmount_group_view, ViewMounts};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: i32) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

struct Client {
    stream: UnixStream,
    buf: String,
    peer_pid: i32,
    pending: bool,
    unit: String,
    starttime: String,
    deadline: i64,
    pidfd: i32,
}

struct Member {
    pid: i32,
    starttime: String,
    unit: String,
    cgroup: String,
    cgroup_mode: bool,
    pidfd: i32,
}

struct Broker {
    group: String,
    me_pid: i32,
    starttime: String,
    inode: u64,
    bud: String,
    phase: String,
    generation: u64,
    snapshot: String,
    members: Vec<Member>,
    clients: Vec<Client>,
    mounts: Option<ViewMounts>,
    cleanup_deadline: i64,
    stop_pending: bool,
    listen: Option<UnixListener>,
    control: Option<UnixListener>,
    listen_fd: i32,
    control_fd: i32,
}

impl Broker {
    fn write(&self) {
        let state = State {
            bud: self.bud.clone(),
            group: self.group.clone(),
            phase: self.phase.clone(),
            pid: self.me_pid,
            starttime: self.starttime.clone(),
            mnt_inode: self.inode,
            generation: self.generation,
            snapshot: self.snapshot.clone(),
            members: self
                .members
                .iter()
                .map(|m| RtMember {
                    pid: m.pid,
                    starttime: m.starttime.clone(),
                    unit: m.unit.clone(),
                    cgroup: m.cgroup.clone(),
                })
                .collect(),
            pending: self
                .clients
                .iter()
                .filter(|c| c.pending)
                .map(|c| Pending {
                    pid: c.peer_pid,
                    starttime: c.starttime.clone(),
                    unit: c.unit.clone(),
                })
                .collect(),
        };
        if let Err(error) = write_state(&state_path(&self.group), &state) {
            eprintln!("group runtime: writing state: {error:#}");
        }
    }

    fn pending_count(&self) -> usize {
        self.clients.iter().filter(|c| c.pending).count()
    }

    fn notify_ready(&self) {
        let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
            return;
        };
        let socket = socket.to_string_lossy().to_string();
        if socket.is_empty() || socket.len() >= 100 {
            return;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return;
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let length;
        if let Some(abstract_name) = socket.strip_prefix('@') {
            let bytes = abstract_name.as_bytes();
            let cap = addr.sun_path.len() - 1;
            let n = bytes.len().min(cap);
            for (i, byte) in bytes[..n].iter().enumerate() {
                addr.sun_path[i + 1] = *byte as _;
            }
            length = (std::mem::size_of::<libc::sa_family_t>() + 1 + n) as libc::socklen_t;
        } else {
            let bytes = socket.as_bytes();
            let cap = addr.sun_path.len() - 1;
            let n = bytes.len().min(cap);
            for (i, byte) in bytes[..n].iter().enumerate() {
                addr.sun_path[i] = *byte as _;
            }
            addr.sun_path[n] = 0;
            length = (std::mem::size_of::<libc::sa_family_t>() + n + 1) as libc::socklen_t;
        }
        let message = b"READY=1\n";
        unsafe {
            libc::sendto(
                fd,
                message.as_ptr().cast(),
                message.len(),
                0,
                (&addr as *const libc::sockaddr_un).cast(),
                length,
            );
            libc::close(fd);
        }
    }

    fn drop_client(&mut self, index: usize) {
        if index >= self.clients.len() {
            return;
        }
        let client = self.clients.remove(index);
        if client.pending {
            self.resolve_pending(client, "eof");
        } else {
            let _ = client.stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn resolve_pending(&mut self, client: Client, why: &str) {
        if proc_alive(client.peer_pid, &client.starttime)
            && mnt_inode_of(client.peer_pid) == self.inode
        {
            self.promote(client, why);
        } else {
            eprintln!(
                "group runtime: pending_dropped pid={} unit={} why={why}",
                client.peer_pid, client.unit
            );
            if client.pidfd >= 0 {
                unsafe { libc::close(client.pidfd) };
            }
            self.write();
        }
    }

    fn promote(&mut self, client: Client, why: &str) {
        let cgroup = read_cgroup_of(client.peer_pid).unwrap_or_default();
        let cgroup_mode = cgroup_matches_unit(&cgroup, &client.unit);
        eprintln!(
            "group runtime: member_joined pid={} unit={} active={} why={why}",
            client.peer_pid,
            client.unit,
            self.members.len() + 1
        );
        self.members.push(Member {
            pid: client.peer_pid,
            starttime: client.starttime.clone(),
            unit: client.unit.clone(),
            cgroup,
            cgroup_mode,
            pidfd: client.pidfd,
        });
        self.cleanup_deadline = 0;
        self.phase = "active".into();
        let mut stream = client.stream.try_clone().ok();
        if let Some(stream) = stream.as_mut() {
            let _ = stream.write_all(b"OK joined\n");
        }
        let _ = client.stream.shutdown(std::net::Shutdown::Both);
        self.write();
    }

    fn remove_member(&mut self, index: usize, why: &str) {
        if index >= self.members.len() {
            return;
        }
        let member = self.members.remove(index);
        eprintln!(
            "group runtime: member_exit pid={} unit={} why={why}",
            member.pid, member.unit
        );
        if member.pidfd >= 0 {
            unsafe { libc::close(member.pidfd) };
        }
        self.write();
        if self.members.is_empty() && self.pending_count() == 0 && !self.stop_pending {
            self.cleanup_deadline = now_ms() + CLEANUP_DELAY_MS;
            self.phase = "cleanup".into();
            eprintln!("group runtime: cleanup_scheduled delay_ms={CLEANUP_DELAY_MS}");
            self.write();
        }
    }

    fn cleanup_idle(&mut self) {
        if let Some(mounts) = self.mounts.take() {
            unmount_group_view(&mounts);
        }
        self.generation = 0;
        self.snapshot.clear();
        self.phase = "idle".into();
        eprintln!("group runtime: runtime_idle");
        self.write();
    }

    fn cleanup_deadline_expired(&mut self) {
        if !self.members.is_empty() || self.pending_count() > 0 {
            self.cleanup_deadline = 0;
            self.phase = "active".into();
            self.write();
            return;
        }
        self.cleanup_deadline = 0;
        self.cleanup_idle();
    }

    fn stop_now(&mut self) -> ! {
        self.phase = "stopping".into();
        self.write();
        if let Some(mounts) = self.mounts.take() {
            unmount_group_view(&mounts);
        }
        let _ = fs::remove_file(state_path(&self.group));
        let _ = fs::remove_file(broker_socket(&self.group));
        let _ = fs::remove_file(control_socket(&self.group));
        eprintln!("group runtime: broker_exit reason=stop pid={}", self.me_pid);
        std::process::exit(0);
    }

    fn handle_stop_signal(&mut self) -> bool {
        if !STOP_REQUESTED.swap(false, Ordering::SeqCst) {
            return false;
        }
        let pending = self.pending_count();
        if !self.members.is_empty() || pending > 0 {
            self.stop_pending = true;
            eprintln!(
                "group runtime: stop_refused active_members={} pending={pending}; draining until members exit",
                self.members.len()
            );
            false
        } else {
            eprintln!("group runtime: stop_accepted active_members=0; broker shutting down");
            self.stop_now();
        }
    }

    fn ensure_overlay(&mut self, generation: u64, snapshot: &str) -> Result<(), String> {
        if self.mounts.is_some() {
            if self.generation != generation || self.snapshot != snapshot {
                return Err(
                    "ERR generation-mismatch: runtime is pinned to another snapshot".into(),
                );
            }
            return Ok(());
        }
        if self.stop_pending {
            return Err("ERR stopping".into());
        }
        let snap =
            read_current_snapshot(&self.group).map_err(|e| format!("ERR not-ready: {e:#}"))?;
        if snap.generation != generation || snap.content_sha256 != snapshot {
            return Err("ERR generation-mismatch: snapshot is not current".into());
        }
        if snap.members.iter().any(|m| m.required && m.missing) {
            return Err("ERR not-ready: required member is missing".into());
        }
        let mut roots: Vec<PathBuf> = Vec::new();
        for member in &snap.members {
            if member.missing {
                continue;
            }
            let root = PathBuf::from(STORES_ROOT)
                .join(&member.software)
                .join(&member.directory);
            if !root.is_dir() {
                return Err(format!(
                    "ERR not-ready: store root missing for {}",
                    member.software
                ));
            }
            roots.push(root);
        }
        if roots.is_empty() {
            return Err("ERR not-ready: no members".into());
        }
        match mount_group_view(&self.group, &roots) {
            Ok(mounts) => {
                self.mounts = Some(mounts);
                self.generation = generation;
                self.snapshot = snapshot.to_string();
                eprintln!(
                    "group runtime: overlay_mounted generation={generation} members={}",
                    roots.len()
                );
                Ok(())
            }
            Err(error) => Err(format!("ERR overlay: {error:#}")),
        }
    }

    fn handle_register(&mut self, index: usize, line: &str) -> Result<()> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 5 || parts[0] != "REGISTER" {
            return Err(anyhow::anyhow!("bad REGISTER"));
        }
        let (group, unit, sha, generation) = (parts[1], parts[2], parts[3], parts[4]);
        if group != self.group || validate_unit(unit).is_err() {
            return Err(anyhow::anyhow!("bad register arguments"));
        }
        let generation: u64 = generation.parse().unwrap_or(0);
        if self.stop_pending {
            let stream = &mut self.clients[index].stream;
            let _ = stream.write_all(b"ERR stopping\n");
            return Ok(());
        }
        for member in &self.members {
            if member.unit == unit && proc_alive(member.pid, &member.starttime) {
                let stream = &mut self.clients[index].stream;
                let _ = stream.write_all(b"ERR duplicate-unit\n");
                return Ok(());
            }
        }
        if self.clients.iter().any(|c| c.pending && c.unit == unit) {
            let stream = &mut self.clients[index].stream;
            let _ = stream.write_all(b"ERR duplicate-pending\n");
            return Ok(());
        }
        if let Err(error) = self.ensure_overlay(generation, sha) {
            eprintln!("group runtime: register_failed unit={unit}: {error}");
            let reply = if error.ends_with('\n') {
                error
            } else {
                format!("{error}\n")
            };
            let _ = self.clients[index].stream.write_all(reply.as_bytes());
            return Ok(());
        }
        if self.cleanup_deadline > 0 {
            self.cleanup_deadline = 0;
            self.phase = "active".into();
            eprintln!("group runtime: cleanup_cancelled_by_register unit={unit}");
        }
        let peer_pid = self.clients[index].peer_pid;
        let starttime = match read_starttime(peer_pid) {
            Some(s) => s,
            None => return Err(anyhow::anyhow!("no peer pid")),
        };
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, peer_pid, 0) } as i32;
        if pidfd < 0 {
            let _ = self.clients[index].stream.write_all(b"ERR pidfd\n");
            return Ok(());
        }
        let client = &mut self.clients[index];
        client.pending = true;
        client.unit = unit.to_string();
        client.starttime = starttime;
        client.pidfd = pidfd;
        client.deadline = now_ms() + PENDING_TIMEOUT_MS;
        self.write();
        let ack = format!("OK {}\n", self.inode);
        let _ = self.clients[index].stream.write_all(ack.as_bytes());
        eprintln!("group runtime: register_pending_persisted unit={unit} pid={peer_pid}");
        Ok(())
    }

    fn handle_joined(&mut self, index: usize) -> Result<()> {
        if !self.clients[index].pending {
            let _ = self.clients[index].stream.write_all(b"ERR not-pending\n");
            return Ok(());
        }
        let pid = self.clients[index].peer_pid;
        let inode = mnt_inode_of(pid);
        if inode != self.inode {
            let _ = self.clients[index]
                .stream
                .write_all(format!("ERR wrong-namespace {inode}\n").as_bytes());
            return Ok(());
        }
        let client = self.clients.remove(index);
        self.promote(client, "joined");
        Ok(())
    }

    fn handle_client_line(&mut self, index: usize, line: &str) -> Result<()> {
        let line = line.trim();
        if line.starts_with("REGISTER ") {
            self.handle_register(index, line)?;
        } else if line == "JOINED" {
            self.handle_joined(index)?;
        } else {
            let _ = self.clients[index].stream.write_all(b"ERR protocol\n");
        }
        Ok(())
    }

    fn accept_into(&mut self, listener: &UnixListener, control: bool) {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut uid: libc::uid_t = 1;
        let mut pid: libc::pid_t = 0;
        let mut cred: libc::ucred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            uid = cred.uid;
            pid = cred.pid;
        }
        let _ = (uid, pid);
        if rc != 0 || cred.uid != 0 || cred.pid <= 0 {
            eprintln!(
                "group runtime: reject_client uid={} pid={}",
                cred.uid, cred.pid
            );
            return;
        }
        if control {
            let mut reader = stream.try_clone().ok();
            let mut buf = [0u8; 256];
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let n = reader
                .as_mut()
                .and_then(|r| r.read(&mut buf).ok())
                .unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).trim().to_uppercase();
            let reply = if request == "STATUS" || request.starts_with("STATUS") {
                format!(
                    "PHASE {} members={} pending={} generation={}\n",
                    self.phase,
                    self.members.len(),
                    self.pending_count(),
                    self.generation
                )
            } else if request.starts_with("STOP") {
                if self.members.is_empty() && self.pending_count() == 0 {
                    let _ = stream.write_all(b"OK stopping\n");
                    self.stop_now();
                } else {
                    format!(
                        "BUSY members={} pending={}\n",
                        self.members.len(),
                        self.pending_count()
                    )
                }
            } else {
                "ERR protocol\n".into()
            };
            let _ = stream.write_all(reply.as_bytes());
            return;
        }
        let _ = stream.set_nonblocking(true);
        self.clients.push(Client {
            stream,
            buf: String::new(),
            peer_pid: cred.pid,
            pending: false,
            unit: String::new(),
            starttime: String::new(),
            deadline: 0,
            pidfd: -1,
        });
    }

    fn pump_clients(&mut self, readable: &[bool]) {
        let mut index = 0usize;
        while index < self.clients.len() {
            let is_readable = readable.get(index).copied().unwrap_or(false);
            index += 1;
            if !is_readable {
                continue;
            }
            let ci = index - 1;
            let mut chunk = [0u8; 512];
            let read = self.clients[ci].stream.read(&mut chunk);
            match read {
                Ok(0) => {
                    self.drop_client(ci);
                    index = index.saturating_sub(1);
                    continue;
                }
                Ok(n) => {
                    let text = String::from_utf8_lossy(&chunk[..n]).to_string();
                    self.clients[ci].buf.push_str(&text);
                    while let Some(pos) = self.clients[ci].buf.find('\n') {
                        let line: String = self.clients[ci].buf.drain(..=pos).collect();
                        let line = line.trim().to_string();
                        if let Err(error) = self.handle_client_line(ci, &line) {
                            eprintln!("group runtime: line error: {error:#}");
                        }
                        if ci >= self.clients.len() {
                            break;
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    self.drop_client(ci);
                    index = index.saturating_sub(1);
                }
            }
        }
    }

    fn expire_pending_and_scan(&mut self) {
        let now = now_ms();
        let mut i = 0usize;
        while i < self.clients.len() {
            if self.clients[i].pending && now >= self.clients[i].deadline {
                let client = self.clients.remove(i);
                eprintln!(
                    "group runtime: pending_timeout pid={} unit={}",
                    client.peer_pid, client.unit
                );
                self.resolve_pending(client, "pending_timeout");
                continue;
            }
            i += 1;
        }
        let mut m = 0usize;
        while m < self.members.len() {
            if self.members[m].cgroup_mode
                && cgroup_namespace_users(&self.members[m].cgroup, self.inode) == 0
            {
                self.remove_member(m, "cgroup_empty");
                continue;
            }
            m += 1;
        }
    }

    fn handle_member_pidfd(&mut self, member_index: usize) {
        if member_index >= self.members.len() {
            return;
        }
        if self.members[member_index].cgroup_mode {
            let users = cgroup_namespace_users(&self.members[member_index].cgroup, self.inode);
            if users > 0 {
                eprintln!(
                    "group runtime: member_main_pid_exit pid={} unit={} cgroup_users={users}; tracking via cgroup",
                    self.members[member_index].pid, self.members[member_index].unit
                );
                if self.members[member_index].pidfd >= 0 {
                    unsafe { libc::close(self.members[member_index].pidfd) };
                    self.members[member_index].pidfd = -1;
                }
                self.write();
            } else {
                self.remove_member(member_index, "pidfd_cgroup_empty");
            }
        } else {
            self.remove_member(member_index, "pidfd");
        }
    }
}

pub(crate) fn run(group: &str) -> Result<()> {
    validate_group(group)?;
    if unsafe { libc::geteuid() } != 0 {
        bail!("group broker must run as root");
    }
    let base = runtime_dir(group);
    fs::create_dir_all(&base)?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;

    let me_pid = std::process::id() as i32;
    let starttime = read_starttime(me_pid).context("reading broker starttime")?;

    // stale state handling: fail closed while old members still use the old runtime
    if let Some(old) = parse_state(&state_path(group)) {
        if proc_alive(old.pid, &old.starttime) {
            eprintln!(
                "group runtime: old broker still alive pid={}; refusing",
                old.pid
            );
            std::process::exit(2);
        }
        let mut live = 0;
        let identities: Vec<(i32, String, String)> = old
            .members
            .iter()
            .map(|m| (m.pid, m.starttime.clone(), m.unit.clone()))
            .chain(
                old.pending
                    .iter()
                    .map(|p| (p.pid, p.starttime.clone(), p.unit.clone())),
            )
            .collect();
        for (pid, starttime, unit) in identities {
            if proc_alive(pid, &starttime) && mnt_inode_of(pid) == old.mnt_inode {
                live += 1;
                eprintln!("group runtime: old_runtime_live_member pid={pid} unit={unit}");
            }
        }
        for member in &old.members {
            if member.cgroup.is_empty() {
                continue;
            }
            let users = cgroup_namespace_users(&member.cgroup, old.mnt_inode);
            if users > 0 {
                live += users;
                eprintln!(
                    "group runtime: old_runtime_live_cgroup unit={} users={users}",
                    member.unit
                );
            }
        }
        if live > 0 {
            eprintln!(
                "group runtime: stale_runtime_still_referenced live_members={live}; failing closed"
            );
            std::process::exit(3);
        }
        eprintln!(
            "group runtime: stale_state_dead_identity_check_passed; removing stale state/socket"
        );
    }
    let _ = fs::remove_file(state_path(group));
    let _ = fs::remove_file(broker_socket(group));
    let _ = fs::remove_file(control_socket(group));

    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            bail!("unshare(CLONE_NEWNS): {}", std::io::Error::last_os_error());
        }
        let slash = std::ffi::CString::new("/").unwrap();
        if libc::mount(
            std::ptr::null(),
            slash.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            bail!("making mounts private: {}", std::io::Error::last_os_error());
        }
    }
    let view_dir = base.join("view");
    fs::create_dir_all(&view_dir)?;

    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handle_signal as *const () as usize;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let listen = UnixListener::bind(broker_socket(group))?;
    fs::set_permissions(broker_socket(group), fs::Permissions::from_mode(0o600))?;
    listen.set_nonblocking(true)?;
    let control = UnixListener::bind(control_socket(group))?;
    fs::set_permissions(control_socket(group), fs::Permissions::from_mode(0o600))?;
    control.set_nonblocking(true)?;

    let mut broker = Broker {
        group: group.to_string(),
        me_pid,
        starttime,
        inode: ns_inode_self(),
        bud: boot_id(),
        phase: "idle".into(),
        generation: 0,
        snapshot: String::new(),
        members: Vec::new(),
        clients: Vec::new(),
        mounts: None,
        cleanup_deadline: 0,
        stop_pending: false,
        listen_fd: listen.as_raw_fd(),
        control_fd: control.as_raw_fd(),
        listen: Some(listen),
        control: Some(control),
    };
    broker.write();
    eprintln!(
        "group runtime: broker_start pid={} group={} bud={} mnt_inode={}",
        broker.me_pid, group, broker.bud, broker.inode
    );
    broker.notify_ready();

    let mut last_scan = 0i64;
    loop {
        if broker.handle_stop_signal() {
            // stop_now exits; unreachable
        }
        if broker.stop_pending && broker.members.is_empty() && broker.pending_count() == 0 {
            eprintln!(
                "group runtime: stop_accepted reason=drain active_members=0; broker shutting down"
            );
            broker.stop_now();
        }
        let now = now_ms();
        if now - last_scan >= 200 {
            broker.expire_pending_and_scan();
            last_scan = now;
        }
        if broker.cleanup_deadline > 0 && now >= broker.cleanup_deadline {
            broker.cleanup_deadline_expired();
        }

        let mut fds: Vec<libc::pollfd> = Vec::new();
        fds.push(libc::pollfd {
            fd: broker.listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        fds.push(libc::pollfd {
            fd: broker.control_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let client_base = fds.len();
        for client in &broker.clients {
            fds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let member_base = fds.len();
        for member in &broker.members {
            if member.pidfd >= 0 {
                fds.push(libc::pollfd {
                    fd: member.pidfd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        let timeout = if broker.cleanup_deadline > 0 { 50 } else { 100 };
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            bail!("poll: {error}");
        }
        if rc == 0 {
            continue;
        }
        // listeners
        if fds[0].revents & libc::POLLIN != 0 {
            let listener = broker.listen.take();
            if let Some(listener) = listener {
                broker.accept_into(&listener, false);
                broker.listen = Some(listener);
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let control = broker.control.take();
            if let Some(control) = control {
                broker.accept_into(&control, true);
                broker.control = Some(control);
            }
        }
        // clients
        let mut readable = vec![false; broker.clients.len()];
        for (i, _) in broker.clients.iter().enumerate() {
            if let Some(fd) = fds.get(client_base + i) {
                if fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
                    && i < readable.len()
                {
                    readable[i] = true;
                }
            }
        }
        broker.pump_clients(&readable);
        // members
        let mut fired: Vec<usize> = Vec::new();
        let mut cursor = member_base;
        for (mi, member) in broker.members.iter().enumerate() {
            if member.pidfd < 0 {
                continue;
            }
            if let Some(fd) = fds.get(cursor) {
                if fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    fired.push(mi);
                }
            }
            cursor += 1;
        }
        for mi in fired.into_iter().rev() {
            broker.handle_member_pidfd(mi);
        }
    }
}
