pub mod proto;

pub mod account;
pub mod backoff;
pub mod config;
pub mod endpoint;
pub mod error;
pub mod features;
pub mod gamelog;
pub mod hostmem;
pub mod launch;
pub mod machine;
pub mod manifest;
pub mod paths;
pub mod pattern;
pub mod platform;
pub mod privatefile;
pub mod process;
pub mod rpc;
pub mod secrets;
pub mod slp;
pub mod state;
pub mod sync;
pub mod transport;
pub mod update;

pub const KEYRING_SERVICE: &str = "dev.mrleonardos.laminara";

pub use error::{CoreError, RpcError};
pub use state::{Account, Core, LoginResult};

use std::sync::OnceLock;

static LAUNCHER_VERSION: OnceLock<String> = OnceLock::new();

/// Версия установленного лаунчера: номер релиза из запечённого конфига
/// (его пишет launcher build), иначе вшитая в шаблон VERSION.
pub fn launcher_version() -> &'static str {
    LAUNCHER_VERSION
        .get()
        .map(String::as_str)
        .unwrap_or(env!("LAMINARA_VERSION"))
}

/// Запомнить версию релиза из запечённого конфига (вызывает лаунчер при старте).
pub fn set_launcher_version(version: &str) {
    let trimmed = version.trim();
    if !trimmed.is_empty() {
        let _ = LAUNCHER_VERSION.set(trimmed.to_string());
    }
}
