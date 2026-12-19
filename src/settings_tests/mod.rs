#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::limits::env_lock;
use crate::settings::*;

mod advisories;
mod defaults_and_sanitization;
mod device_id_persistence;
mod device_id_validation;
mod fallback_and_types;
mod persistence_and_io_1;
mod persistence_and_io_2;
mod schema_versions;
