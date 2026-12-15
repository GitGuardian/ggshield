//! Opening a URL in the web browser of the person who runs a command.

use std::env;
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use tracing::debug;

/// The separator of the commands in `BROWSER`.
#[cfg(windows)]
const BROWSER_SEPARATOR: char = ';';
#[cfg(not(windows))]
const BROWSER_SEPARATOR: char = ':';

/// Opens `url` with the first command of `BROWSER` that succeeds, or else with
/// the opener of the platform, as Python's `webbrowser` does: it starts a known
/// graphical browser of `BROWSER` and the opener of the platform without waiting,
/// and waits for the other commands of `BROWSER`, such as `lynx`. A failure is
/// logged and otherwise ignored: the command also shows the URL.
pub fn open(url: &str) {
    if let Some(browsers) = env::var_os("BROWSER") {
        let browsers = browsers.to_string_lossy();
        for browser in browsers.split(BROWSER_SEPARATOR) {
            let Some(command) = browser_command(browser, url) else {
                continue;
            };
            let opened = if is_graphical(&command[0]) {
                spawn(command)
            } else {
                run(command)
            };
            if opened {
                return;
            }
        }
    }
    spawn(platform_command(url));
}

/// The graphical browsers and openers that Python's `webbrowser` starts in the
/// background when `BROWSER` names them. It waits for any other command.
const GRAPHICAL_BROWSERS: &[&str] = &[
    "brave",
    "brave-browser",
    "chrome",
    "chromium",
    "chromium-browser",
    "epiphany",
    "firefox",
    "gio",
    "google-chrome",
    "iceape",
    "iceweasel",
    "kfmclient",
    "konqueror",
    "microsoft-edge",
    "mozilla",
    "netscape",
    "opera",
    "seamonkey",
    "x-www-browser",
    "xdg-open",
];

/// Whether `program`, a path or a name, is a graphical browser that runs on
/// after the URL is open, and must not be waited for.
fn is_graphical(program: &str) -> bool {
    let name = Path::new(program)
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    GRAPHICAL_BROWSERS.contains(&name.as_str())
}

/// The command that a `BROWSER` entry runs for `url`: its words, with `%s`
/// replaced by the URL, or the URL as the last argument if no word has `%s`.
/// `None` for an empty entry.
fn browser_command(browser: &str, url: &str) -> Option<Vec<String>> {
    let words: Vec<&str> = browser.split_whitespace().collect();
    if words.is_empty() {
        return None;
    }
    let mut command: Vec<String> = words.iter().map(|word| word.replace("%s", url)).collect();
    if !words.iter().any(|word| word.contains("%s")) {
        command.push(url.to_owned());
    }
    Some(command)
}

/// The command of the platform that opens `url`. On Windows, `rundll32` receives
/// the URL as one argument, which `cmd /c start` would split at `&`.
fn platform_command(url: &str) -> Vec<String> {
    let program: &[&str] = if cfg!(target_os = "macos") {
        &["open"]
    } else if cfg!(windows) {
        &["rundll32", "url.dll,FileProtocolHandler"]
    } else {
        &["xdg-open"]
    };
    program
        .iter()
        .map(|word| (*word).to_owned())
        .chain([url.to_owned()])
        .collect()
}

/// Runs `command` with the terminal of ggshield, as Python's `webbrowser` does,
/// so that a browser of the terminal such as `lynx` works. Returns whether it
/// succeeded.
fn run(command: Vec<String>) -> bool {
    match browser_process(&command, false).and_then(|mut process| process.wait()) {
        Ok(status) if status.success() => true,
        Ok(status) => {
            debug!(?command, %status, "the browser failed");
            false
        }
        Err(error) => {
            debug!(?command, %error, "could not open the browser");
            false
        }
    }
}

/// Starts `command` without waiting for it, with no input and its output
/// discarded. Returns whether it started.
fn spawn(command: Vec<String>) -> bool {
    match browser_process(&command, true) {
        Ok(_) => true,
        Err(error) => {
            debug!(?command, %error, "could not open the browser");
            false
        }
    }
}

/// Starts `command`. If `detached`, it has no input and its output is discarded.
/// Otherwise it inherits stdin, stdout and stderr.
fn browser_process(command: &[String], detached: bool) -> io::Result<Child> {
    let Some((program, arguments)) = command.split_first() else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    let mut process = Command::new(program);
    process.args(arguments);
    if detached {
        process
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    }
    process.spawn()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN an entry of `BROWSER`
    /// WHEN the command for a URL is built
    /// THEN `%s` is replaced by the URL, or the URL is added last, and an empty
    /// entry is no command.
    #[parameterized(
        program = { "firefox", Some(vec!["firefox", "https://x?a=1&b=2"]) },
        with_options = { "firefox --new-tab", Some(vec!["firefox", "--new-tab", "https://x?a=1&b=2"]) },
        placeholder = { "open -u %s now", Some(vec!["open", "-u", "https://x?a=1&b=2", "now"]) },
        empty = { "  ", None },
    )]
    fn the_command_of_a_browser_entry(browser: &str, expected: Option<Vec<&str>>) {
        let expected =
            expected.map(|words| words.into_iter().map(str::to_owned).collect::<Vec<_>>());

        assert_eq!(browser_command(browser, "https://x?a=1&b=2"), expected);
    }

    /// GIVEN the program of a `BROWSER` entry
    /// WHEN it is checked
    /// THEN only a known graphical browser, by name or path, is not waited for.
    #[parameterized(
        name = { "firefox", true },
        path = { "/usr/bin/google-chrome", true },
        windows_path = { "C:/Program Files/Mozilla Firefox/firefox.exe", true },
        terminal = { "lynx", false },
        unknown = { "my-browser", false },
    )]
    fn graphical_browsers_are_not_waited_for(program: &str, expected: bool) {
        assert_eq!(is_graphical(program), expected);
    }
}
