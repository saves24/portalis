//! Walking a link target one component at a time. Absolute targets restart at
//! `/`; relative targets stay under the target root.

mod fd;
mod path;
mod state;

pub(super) use path::{absolute_target, normalize};
pub(super) use state::{finish_target_validation, resolve_target_root, walk_target_components};
