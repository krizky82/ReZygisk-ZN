//! The module's rebranded locations: the single definition for Rust code (the C side has
//! `loader/src/include/zn_paths.h`). `combined/build.py` refuses to pack anything that still
//! contains the upstream `/data/adb/rezygisk` paths.

macro_rules! state_dir {
    () => {
        "/data/adb/rezygisk-zn"
    };
}
macro_rules! module_dir {
    () => {
        "/data/adb/modules/rezygisk-zn"
    };
}

/// Module id (its directory name under `/data/adb/modules`).
pub const MODULE_ID: &str = "rezygisk-zn";
/// Runtime state directory (sockets, diagnostics).
pub const STATE_DIR: &str = state_dir!();
/// Installed module directory.
pub const MODULE_DIR: &str = module_dir!();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_consistent() {
        assert_eq!(STATE_DIR, format!("/data/adb/{MODULE_ID}"));
        assert_eq!(MODULE_DIR, format!("/data/adb/modules/{MODULE_ID}"));
    }
}
