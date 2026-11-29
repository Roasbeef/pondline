//// The code prompt hides the terminal's echo, and nothing else does.
////
//// Hiding echo is the one place the CLI changes terminal state, so what is
//// pinned here is when it happens: only for the prompt, only on a terminal.
//// The raw-terminal read itself needs a pseudo-terminal and is checked by
//// hand (`packages/daemon/CLAUDE.md`).

import daemon/cli.{InputFile, InputPrompt, InputStdin, NoInput}
import daemon/cli_run.{HideEcho, KeepEcho, StdinStream, StdinTerminal}
import daemon/internal/ffi_local_system

pub fn prompt_on_a_terminal_hides_echo_test() {
  assert cli_run.echo_policy(InputPrompt, StdinTerminal) == HideEcho
}

pub fn prompt_on_a_stream_keeps_echo_test() {
  assert cli_run.echo_policy(InputPrompt, StdinStream) == KeepEcho
}

pub fn scripted_inputs_never_hide_echo_test() {
  assert cli_run.echo_policy(InputStdin, StdinTerminal) == KeepEcho
  assert cli_run.echo_policy(InputFile("code.txt"), StdinTerminal) == KeepEcho
  assert cli_run.echo_policy(NoInput, StdinTerminal) == KeepEcho
}

// The test runner's standard input is not a terminal under `make`, and a
// hidden read there must refuse rather than fall back to an echoed one.
pub fn hidden_read_refuses_without_a_terminal_test() {
  let outcome = case ffi_local_system.stdin_is_terminal() {
    True -> Error("not_a_terminal")
    False -> ffi_local_system.read_hidden_line(16)
  }

  assert outcome == Error("not_a_terminal")
}
