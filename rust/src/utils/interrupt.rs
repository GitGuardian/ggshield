//! Catching Ctrl-C while a command waits, so that it aborts as Python's
//! `click.Abort` does instead of being killed.

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{FALSE, TRUE};
#[cfg(windows)]
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
#[cfg(windows)]
use windows_sys::core::BOOL;

/// Whether Ctrl-C was pressed since the last `CatchInterrupt` was created.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Whether a `CatchInterrupt` is alive. On Windows the handler stays installed and
/// lets Ctrl-C take its default action when no `CatchInterrupt` is alive.
#[cfg(windows)]
static CATCHING: AtomicBool = AtomicBool::new(false);

/// Records Ctrl-C instead of ending the process, until it is dropped. Then Ctrl-C
/// does what it did before.
pub struct CatchInterrupt {
    #[cfg(unix)]
    previous: libc::sighandler_t,
}

impl CatchInterrupt {
    pub fn new() -> Self {
        INTERRUPTED.store(false, Ordering::SeqCst);
        #[cfg(windows)]
        {
            static INSTALL: std::sync::Once = std::sync::Once::new();
            CATCHING.store(true, Ordering::SeqCst);
            // SAFETY: the handler only reads its argument and stores atomics.
            INSTALL.call_once(|| unsafe {
                SetConsoleCtrlHandler(Some(on_ctrl_event), TRUE);
            });
        }
        Self {
            // SAFETY: the handler only stores an atomic, which is async-signal-safe,
            // and `drop` restores the previous disposition.
            #[cfg(unix)]
            previous: unsafe {
                libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t)
            },
        }
    }

    /// Whether Ctrl-C was pressed since `self` was created.
    pub fn interrupted(&self) -> bool {
        Self::is_pending()
    }

    /// Whether Ctrl-C was pressed since the last `CatchInterrupt` was created, for a
    /// thread that cannot borrow it.
    pub fn is_pending() -> bool {
        INTERRUPTED.load(Ordering::SeqCst)
    }

    /// Waits a moment for a Ctrl-C that was sent, but not handled yet. On Windows
    /// a console event runs its handler on another thread.
    pub fn settle(&self) {
        #[cfg(windows)]
        {
            let deadline = Instant::now() + Duration::from_secs(1);
            while !self.interrupted() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl Default for CatchInterrupt {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CatchInterrupt {
    fn drop(&mut self) {
        #[cfg(windows)]
        CATCHING.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        if self.previous != libc::SIG_ERR {
            // SAFETY: `previous` is the disposition that `signal` returned.
            unsafe {
                libc::signal(libc::SIGINT, self.previous);
            }
        }
    }
}

#[cfg(unix)]
extern "C" fn on_sigint(_signal: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Records Ctrl-C and Ctrl-Break while a `CatchInterrupt` is alive. Every other
/// event, and every event when none is alive, takes its default action.
#[cfg(windows)]
unsafe extern "system" fn on_ctrl_event(ctrl_type: u32) -> BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT if CATCHING.load(Ordering::SeqCst) => {
            INTERRUPTED.store(true, Ordering::SeqCst);
            TRUE
        }
        _ => FALSE,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::utils::test_utils::exclusive;

    /// GIVEN a `CatchInterrupt`
    /// WHEN SIGINT is raised
    /// THEN the process goes on, and the catcher reports the interruption.
    #[test]
    fn sigint_is_recorded() {
        let _guard = exclusive();
        let catcher = CatchInterrupt::new();
        assert!(!catcher.interrupted());

        // SAFETY: the catcher handles SIGINT.
        unsafe {
            libc::raise(libc::SIGINT);
        }

        assert!(catcher.interrupted());
    }
}
