//// The operating-system calls the local API and the CLI need.
////
//// Gleam has no way to read the monotonic clock, create a file readable
//// only by its owner, read a file's mode, write raw bytes to standard
//// output or read the environment without a package, and none of those
//// packages is worth a dependency for one call. They live behind this one
//// module so the rest of the package stays free of `@external`.

/// A monotonic millisecond reading. Only differences between two readings
/// mean anything.
@external(erlang, "daemon_local_ffi", "monotonic_ms")
pub fn monotonic_ms() -> Int

/// Creates `path` with mode 0600 and writes `bytes` into it. It refuses an
/// existing file, and the file is restricted before the bytes are written.
/// The error is the POSIX reason, such as `eexist`.
@external(erlang, "daemon_local_ffi", "create_private_file")
pub fn create_private_file(path: String, bytes: BitArray) -> Result(Nil, String)

/// Atomically writes `bytes` to `path` with mode 0600, replacing any existing file.
@external(erlang, "daemon_local_ffi", "write_private_file")
pub fn write_private_file(path: String, bytes: BitArray) -> Result(Nil, String)

/// Creates a directory and its parents if missing, then sets the directory
/// itself to mode 0700.
@external(erlang, "daemon_local_ffi", "make_private_dir")
pub fn make_private_dir(path: String) -> Result(Nil, String)

/// The permission bits of a path, such as `0o600`.
@external(erlang, "daemon_local_ffi", "file_mode")
pub fn file_mode(path: String) -> Result(Int, String)

/// Writes raw bytes to standard output, without any re-encoding.
@external(erlang, "daemon_local_ffi", "write_stdout")
pub fn write_stdout(bytes: BitArray) -> Result(Nil, String)

/// Whether standard output is a terminal, as opposed to a file or a pipe.
@external(erlang, "daemon_local_ffi", "stdout_is_terminal")
pub fn stdout_is_terminal() -> Bool

/// Reads standard input to its end. The error is `too_large` when more than
/// `max` bytes arrive.
@external(erlang, "daemon_local_ffi", "read_stdin")
pub fn read_stdin(max: Int) -> Result(BitArray, String)

/// Reads one line from standard input, newline included, for a prompt. An
/// empty answer means standard input ended. The error is `too_large` when
/// the line is longer than `max` bytes. `gleam_stdlib` and `gleam_erlang`
/// read nothing from standard input, so this is the shim's `file:read_line`.
@external(erlang, "daemon_local_ffi", "read_stdin_line")
pub fn read_stdin_line(max: Int) -> Result(BitArray, String)

/// Whether standard input is a terminal, as opposed to a file or a pipe.
@external(erlang, "daemon_local_ffi", "stdin_is_terminal")
pub fn stdin_is_terminal() -> Bool

/// Reads one line from the terminal without showing what is typed, newline
/// included, for a secret. An empty answer means input ended. The error is
/// `too_large` past `max` characters, `not_a_terminal` when standard input
/// is not a terminal, and `no_hidden_input` when the VM cannot turn the
/// terminal's echo off (it needs standard output to be a terminal too).
/// OTP's `{echo, false}` option does nothing under `-noshell`, and `stty`
/// would be an external program, so the shim uses OTP's raw terminal mode;
/// the reasoning is in `daemon_local_ffi.erl`.
@external(erlang, "daemon_local_ffi", "read_hidden_line")
pub fn read_hidden_line(max: Int) -> Result(BitArray, String)

/// The value of an environment variable.
@external(erlang, "daemon_local_ffi", "getenv")
pub fn getenv(name: String) -> Result(String, Nil)

/// Finds an executable named `name` on `PATH`.
@external(erlang, "daemon_local_ffi", "find_executable")
pub fn find_executable(name: String) -> Result(String, Nil)

/// Lowercase operating-system family name (`"darwin"` or `"linux"`).
@external(erlang, "daemon_local_ffi", "host_os")
pub fn host_os() -> Result(String, Nil)

/// Expands `path` against the current working directory into an absolute path.
@external(erlang, "daemon_local_ffi", "absolute_path")
pub fn absolute_path(path: String) -> String

/// Effective numeric user id of the current process.
@external(erlang, "daemon_local_ffi", "current_uid")
pub fn current_uid() -> Result(Int, String)

/// Runs `executable` directly (`spawn_executable`, no shell) with `args` and a
/// millisecond timeout, returning `#(exit_status, combined_output)`.
@external(erlang, "daemon_local_ffi", "run_program")
pub fn run_program(
  executable: String,
  args: List(String),
  timeout_ms: Int,
) -> Result(#(Int, String), String)

/// Stops the VM with `code` after flushing output.
@external(erlang, "erlang", "halt")
pub fn halt(code: Int) -> Nil
