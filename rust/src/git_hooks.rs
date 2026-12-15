//! Git hook scripts that run ggshield: where they go and what they contain.

mod hook;
mod hooks_dir;

pub use hook::{
    ExistingHook, GitHookError, HookReaders, HookType, LocalHook, create_hook,
    hook_invokes_ggshield, hook_is_outdated, upgrade_hook,
};
pub use hooks_dir::{
    HooksScope, configure_hooks_dir, configured_hooks_dir, default_hooks_dir, local_hooks_dir,
    set_hooks_dir, shadowing_hooks_dir,
};
