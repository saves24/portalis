//! Dispatching a recipe's build steps for the supported build systems.

mod cargo;
mod configure;
mod dispatch;
mod gn;
mod languages;

pub(crate) use dispatch::{run_build_steps, BuildStep};

