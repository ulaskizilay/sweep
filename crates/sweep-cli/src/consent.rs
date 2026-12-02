//! One question, asked the same way by every command that changes something.
//!
//! Two properties matter more than the wording:
//!
//! * **A pipe is never a yes.** Reading the answer from stdin means a cron job
//!   or a shell loop can answer a prompt with its own input, so a run whose
//!   stdin is not a terminal is declined before the question is printed. `--yes`
//!   is the only way to say yes without a person.
//! * **A decline is a statement, not silence.** The caller gets text that says
//!   nothing happened and what to run instead, and it exits with a code of its
//!   own, so "it did nothing" can never be mistaken for "it worked".
//!
//! The prompt goes to stderr and the answer comes from stdin, so `sweep clean
//! --dry-run > plan.txt` still shows the question on the terminal.

use std::io::{self, BufRead, IsTerminal, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
    Granted,
    /// Refusal text, phrased so the user knows nothing happened and what to do.
    Declined(String),
}

/// Asks `prompt` unless `yes` was given.
///
/// `what` completes the sentence "refusing to ___ without confirmation" and is
/// what the user reads when there is nobody to ask.
pub fn ask(prompt: &str, what: &str, yes: bool) -> Consent {
    let stdin = io::stdin();
    let is_terminal = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut output = io::stderr();
    ask_with(prompt, what, yes, is_terminal, &mut input, &mut output)
}

fn ask_with(
    prompt: &str,
    what: &str,
    yes: bool,
    is_terminal: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Consent {
    if yes {
        return Consent::Granted;
    }
    if !is_terminal {
        return Consent::Declined(format!(
            "refusing to {what} without confirmation: stdin is not a terminal. \
             Re-run with --yes if that is what you meant; nothing was changed."
        ));
    }

    let _ = write!(output, "{prompt} [y/N] ");
    let _ = output.flush();

    let mut answer = String::new();
    match input.read_line(&mut answer) {
        // EOF on a terminal: the user closed the prompt, which is a no.
        Ok(0) => Consent::Declined("no answer on stdin; nothing was changed".to_string()),
        Ok(_) => match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => Consent::Granted,
            _ => Consent::Declined(
                "cancelled; nothing was changed. Re-run with --dry-run to review the plan first."
                    .to_string(),
            ),
        },
        Err(error) => Consent::Declined(format!(
            "could not read the answer ({error}); nothing was changed"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn yes_is_a_consent_without_a_terminal() {
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();
        assert_eq!(
            ask_with(
                "Continue?",
                "remove 3 items",
                true,
                false,
                &mut input,
                &mut output
            ),
            Consent::Granted
        );
    }

    #[test]
    fn a_pipe_is_declined_even_when_it_holds_a_yes() {
        let mut input = Cursor::new(b"yes\n");
        let mut output = Vec::new();
        match ask_with(
            "Continue?",
            "remove 3 items",
            false,
            false,
            &mut input,
            &mut output,
        ) {
            Consent::Declined(text) => {
                assert!(text.contains("nothing was changed"), "{text}");
                assert!(
                    text.contains("--yes"),
                    "the refusal names the way forward: {text}"
                );
            }
            Consent::Granted => panic!("a pipe must never answer a prompt"),
        }
        assert!(
            output.is_empty(),
            "a non-terminal run does not print a prompt"
        );
    }

    #[test]
    fn terminal_yes_grants_and_no_or_eof_declines() {
        let mut out = Vec::new();
        assert_eq!(
            ask_with(
                "Continue?",
                "remove 3 items",
                false,
                true,
                &mut Cursor::new(b"y\n"),
                &mut out
            ),
            Consent::Granted
        );
        assert!(String::from_utf8_lossy(&out).contains("Continue? [y/N] "));

        assert!(matches!(
            ask_with(
                "Continue?",
                "remove 3 items",
                false,
                true,
                &mut Cursor::new(b"n\n"),
                &mut Vec::new()
            ),
            Consent::Declined(_)
        ));
        assert!(matches!(
            ask_with(
                "Continue?",
                "remove 3 items",
                false,
                true,
                &mut Cursor::new(b""),
                &mut Vec::new()
            ),
            Consent::Declined(_)
        ));
    }
}
