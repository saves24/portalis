//! Per-app sandbox policy for a container.

/// One path the sandbox binds, either verbatim or through the caller's shell.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum BindPath {
    Pwd,
    HomeSubdir(String),
    Literal(String),
    Mapped { source: String, target: String },
}

pub(crate) struct DeviceBind {
    pub(crate) path: String,
}

/// What one package may reach from inside its sandbox.
pub(crate) struct Policy {
    pub(crate) network: bool,
    pub(crate) read: Vec<BindPath>,
    pub(crate) write: Vec<BindPath>,
    pub(crate) host: Vec<BindPath>,
    pub(crate) devices: Vec<DeviceBind>,
    /// Address-space ceiling in MiB; zero leaves it unlimited.
    pub(crate) memory_max_mb: u64,
    /// CPU-time ceiling in seconds; zero leaves it unlimited.
    pub(crate) cpu_seconds: u64,
    /// Process-count ceiling; zero leaves it unlimited.
    pub(crate) pids_max: u64,
    /// Per-tmpfs size ceiling in MiB; zero leaves it unlimited.
    pub(crate) tmpfs_mb: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            network: false,
            read: Vec::new(),
            write: Vec::new(),
            host: Vec::new(),
            devices: Vec::new(),
            memory_max_mb: 1024,
            cpu_seconds: 3600,
            pids_max: 256,
            tmpfs_mb: 256,
        }
    }
}
