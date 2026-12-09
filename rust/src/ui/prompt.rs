//! Reading the answer to a prompt, on the terminal or from a pipe.

use std::fs::OpenOptions;
use std::io::{BufRead, ErrorKind, Result as IoResult};

use rpassword::ConfigBuilder;

use crate::utils::interrupt::CatchInterrupt;

/// The terminal of the process, which Python's getpass also reads.
#[cfg(windows)]
const TERMINAL: (&str, &str) = ("CONIN$", "CONOUT$");
#[cfg(not(windows))]
const TERMINAL: (&str, &str) = ("/dev/tty", "/dev/tty");

/// Whether the process has a terminal to prompt on, whatever stdin and stderr are.
pub(super) fn has_terminal() -> bool {
    let (input, output) = TERMINAL;
    OpenOptions::new().read(true).open(input).is_ok()
        && OpenOptions::new().write(true).open(output).is_ok()
}

/// Writes `prompt` on the terminal and reads a line there without showing it.
/// `None` when the person ends the input or presses Ctrl-C. The terminal is
/// restored in both cases.
pub(super) fn read_hidden_line(prompt: &str) -> IoResult<Option<String>> {
    let (input, output) = TERMINAL;
    let config = ConfigBuilder::new()
        .input_file_path(input)
        .output_file_path(output)
        .build();
    // Ctrl-C reaches the prompt as a key, and rpassword sends SIGINT, or a console
    // event on Windows, before the terminal is restored. It is caught during the
    // read so that the terminal is restored, and the command aborts as for the end
    // of the input.
    let answer = {
        let catcher = CatchInterrupt::new();
        let answer = rpassword::prompt_password_with_config(prompt, config);
        if answer
            .as_ref()
            .is_err_and(|error| error.kind() == ErrorKind::Interrupted)
        {
            catcher.settle();
        }
        answer
    };
    match answer {
        Ok(line) => Ok(Some(line)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::Interrupted | ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Reads a line of `input`, without its line ending. `None` at the end of the
/// input.
pub(super) fn read_line(input: &mut impl BufRead) -> IoResult<Option<String>> {
    input.lines().next().transpose()
}

#[cfg(test)]
mod tests {
    use yare::parameterized;

    use super::*;

    /// GIVEN a line read from a pipe
    /// WHEN it is read
    /// THEN only the final `\n` or `\r\n` goes, and other spaces stay.
    #[parameterized(
        unix = { "code\n", "code" },
        windows = { "code\r\n", "code" },
        none = { "code", "code" },
        spaces_kept = { " code \n", " code " },
    )]
    fn the_line_ending_is_removed(line: &str, expected: &str) {
        assert_eq!(
            read_line(&mut line.as_bytes()).expect("line").as_deref(),
            Some(expected)
        );
    }

    /// GIVEN a pipe with a line, then the end of the input
    /// WHEN two lines are read
    /// THEN the first is the line and the second is `None`.
    #[test]
    fn the_end_of_the_input_is_none() {
        let mut input = "code\n".as_bytes();

        assert_eq!(
            read_line(&mut input).expect("line"),
            Some("code".to_owned())
        );
        assert_eq!(read_line(&mut input).expect("line"), None);
    }
}
