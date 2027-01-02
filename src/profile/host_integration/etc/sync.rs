//! /etc synchronization and application.

mod candidates;
mod run;
use candidates::{apply_etc_directories, collect_etc_candidates};
pub(crate) use run::sync_etc;

use std::fs;
use std::path::Path;

use anyhow::Result;

use super::super::links::*;
use super::super::EtcKind;
use super::paths::*;
use super::state::read_source_verified;
use crate::paths::Paths;
use crate::profile::model::{profile_name, read_current_manifest};
use crate::store::layout::list_entries;
