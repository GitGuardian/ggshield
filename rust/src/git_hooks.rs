//! Git hook scripts that run ggshield: where they go and what they contain.

mod hook;
mod hooks_dir;

pub use hook::{ExistingHook, GitHookError, HookType, LocalHook, create_hook};
pub use hooks_dir::{configure_global_hooks_dir, local_hooks_dir};
