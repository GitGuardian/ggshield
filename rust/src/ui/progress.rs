use std::env;

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};

const WITH_TOTAL: &str = "{msg} {wide_bar} {percent:>3}% {pos} / {len}";

const WITHOUT_TOTAL: &str = "{msg} {pos}";

/// The progress bars of the process, on stderr. They are shown only if stderr is a
/// terminal and `GG_PLAINTEXT_OUTPUT` is not set.
#[derive(Debug, Clone)]
pub(super) struct Bars(MultiProgress);

impl Bars {
    /// Returns the bars of the process, with no bar yet.
    pub(super) fn new() -> Self {
        let plain_text = env::var_os("GG_PLAINTEXT_OUTPUT").is_some_and(|value| !value.is_empty());
        if plain_text {
            Self(MultiProgress::with_draw_target(ProgressDrawTarget::hidden()))
        } else {
            Self(MultiProgress::new())
        }
    }

    /// Adds a bar for `total` steps, or a count of steps when the total is unknown,
    /// and draws it.
    pub(super) fn add(&self, total: Option<usize>) -> Progress {
        let (bar, template) = match total {
            Some(total) => (ProgressBar::new(total as u64), WITH_TOTAL),
            None => (ProgressBar::no_length(), WITHOUT_TOTAL),
        };
        let style = ProgressStyle::with_template(template)
            .expect("the template is valid")
            .progress_chars("━╸─");
        let bar = self
            .0
            .add(bar.with_style(style).with_message("Scanning..."));
        bar.tick();
        Progress { bar }
    }

    /// Runs `print` with the bars removed from the terminal, then draws them again,
    /// so that what it prints appears above them. Returns what `print` returns.
    pub(super) fn suspend<R>(&self, print: impl FnOnce() -> R) -> R {
        self.0.suspend(print)
    }
}

/// A progress bar on stderr. It is removed from the terminal when it is dropped,
/// so that what is printed next starts on an empty line.
#[derive(Debug)]
pub struct Progress {
    bar: ProgressBar,
}

impl Progress {
    /// Moves the bar forward by `amount` steps.
    pub fn advance(&self, amount: usize) {
        self.bar.inc(amount as u64);
    }
}

impl Drop for Progress {
    /// Removes the bar from the terminal.
    fn drop(&mut self) {
        self.bar.finish_and_clear();
    }
}
