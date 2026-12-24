%% The Erlang shim for the `tor` package: the sidecar port, the unix
%% sockets of outbound streams, and TLS over an exit stream.
%%
%% Custom Erlang is a last resort, taken only where gleam_erlang and
%% gleam_otp cannot express the thing. Two things force it here: an
%% Erlang port is opened and written through BIFs with option lists that
%% have no Gleam binding, and passive-mode unix sockets need gen_tcp's
%% `{local, Path}` address. TLS needs OTP's `ssl` over a socket that is
%% already open, which no Gleam package offers. Every function catches every exception and
%% returns `{ok, X} | {error, Reason}` in the shape of a Gleam `Result`,
%% with `Reason` an atom matching a variant of the Gleam error type, so no
%% Erlang exception, and no Erlang term that was not built here, crosses
%% into Gleam.
-module(tor_ffi).

-export([open_sidecar/2, send_frame/2, close_port/1, port_os_pid/1,
         classify_message/1,
         connect_unix/2, socket_send/3, socket_recv/3, socket_set_line/2,
         socket_set_raw/1, socket_close/1,
         tls_decode_roots/1, tls_connect/4, tls_send/2, tls_recv/2,
         tls_close/1]).

%% For #cert{}, the decoded form `ssl` takes trusted certificates in.
-include_lib("public_key/include/public_key.hrl").

%% Starts the sidecar binary as a `{packet, 4}` port. The arguments are the
%% state directory and an option, and no secret is ever passed on the
%% command line.
%% `exit_status` makes the VM tell the owner when the process dies, and
%% `use_stdio` makes stdin and stdout the frame channel; stderr is left
%% inherited, so the sidecar's diagnostics reach the VM's stderr.
open_sidecar(Binary, Args) ->
    try
        Path = unicode:characters_to_list(Binary),
        ArgList = [unicode:characters_to_list(A) || A <- Args],
        Port = open_port({spawn_executable, Path},
                         [{packet, 4}, binary, exit_status, use_stdio,
                          {args, ArgList}]),
        {ok, Port}
    catch _:_ -> {error, nil}
    end.

%% Sends one control frame. `{packet, 4}` adds the length prefix.
send_frame(Port, Frame) ->
    try port_command(Port, Frame) of
        true -> {ok, nil}
    catch _:_ -> {error, nil}
    end.

%% Closing the port closes the sidecar's stdin, which is the signal for
%% it to exit.
close_port(Port) ->
    try port_close(Port) of
        true -> {ok, nil}
    catch _:_ -> {error, nil}
    end.

%% The operating system pid of the sidecar, for tests and diagnostics.
port_os_pid(Port) ->
    try erlang:port_info(Port, os_pid) of
        {os_pid, Pid} when is_integer(Pid) -> {ok, Pid};
        _ -> {error, nil}
    catch _:_ -> {error, nil}
    end.

%% Classifies a message in the actor's mailbox. Only the two port
%% messages we asked for (`data` and `exit_status`) are named; anything
%% else is `{error, nil}` and is ignored, so a stray message can never be
%% mistaken for a frame. The Gleam variants `PortData` and `PortExit`
%% compile to `port_data` and `port_exit`.
classify_message({Port, {data, Data}}) when is_port(Port), is_binary(Data) ->
    {ok, {port_data, Port, Data}};
classify_message({Port, {exit_status, Status}})
  when is_port(Port), is_integer(Status) ->
    {ok, {port_exit, Port, Status}};
classify_message(_) ->
    {error, nil}.

%% Connects to the sidecar's outbound socket in passive mode, so the
%% caller reads when it is ready and the kernel buffer is the backpressure.
%% The handshake reply is one line, so the socket starts in line mode
%% with a small buffer.
connect_unix(Path, Timeout) ->
    try gen_tcp:connect({local, unicode:characters_to_list(Path)}, 0,
                        [binary, {active, false}, {packet, line},
                         {buffer, 512}], Timeout) of
        {ok, Socket} -> {ok, Socket};
        {error, timeout} -> {error, timeout};
        {error, closed} -> {error, closed};
        {error, _} -> {error, socket_failed}
    catch _:_ -> {error, socket_failed}
    end.

%% Sends all of the data or reports why not. `Timeout` bounds how long a
%% full socket may block the sender, which is how a slow reader shows up.
socket_send(Socket, Data, Timeout) ->
    try
        ok = inet:setopts(Socket, [{send_timeout, Timeout},
                                   {send_timeout_close, false}]),
        case gen_tcp:send(Socket, Data) of
            ok -> {ok, nil};
            {error, timeout} -> {error, timeout};
            {error, closed} -> {error, closed};
            {error, _} -> {error, socket_failed}
        end
    catch _:_ -> {error, socket_failed}
    end.

%% Receives between one and `Max` bytes, or one line in line mode.
%% `{buffer, Max}` caps what a receive of length 0 returns, so the caller
%% never gets more than it asked for and nothing is held back.
socket_recv(Socket, Max, Timeout) ->
    try
        ok = inet:setopts(Socket, [{buffer, Max}]),
        case gen_tcp:recv(Socket, 0, Timeout) of
            {ok, Data} -> {ok, Data};
            {error, timeout} -> {error, timeout};
            {error, closed} -> {error, closed};
            {error, _} -> {error, socket_failed}
        end
    catch _:_ -> {error, socket_failed}
    end.

%% Switches the socket to line mode for the handshake reply.
socket_set_line(Socket, Max) ->
    try inet:setopts(Socket, [{packet, line}, {buffer, Max}]) of
        ok -> {ok, nil};
        _ -> {error, socket_failed}
    catch _:_ -> {error, socket_failed}
    end.

%% Switches the socket to raw bytes once the handshake is done.
socket_set_raw(Socket) ->
    try inet:setopts(Socket, [{packet, raw}]) of
        ok -> {ok, nil};
        _ -> {error, socket_failed}
    catch _:_ -> {error, socket_failed}
    end.

socket_close(Socket) ->
    try gen_tcp:close(Socket) of
        ok -> {ok, nil}
    catch _:_ -> {error, nil}
    end.

%% ------------------------------------------------------------------- TLS

%% Decodes a PEM bundle into the decoded certificates `ssl` takes. Nothing
%% is skipped: an entry that is not a certificate, and a certificate that
%% does not decode, refuse the whole bundle, because a store that silently
%% lost a root would fail later and look like a network fault. A bundle
%% with no certificate is refused too, so no caller can hold an empty list.
%% `public_key:cacerts_load/1` is not used. It fills one store for the whole
%% VM, and `cacerts_get/0` reads the host's certificates whenever that store
%% is empty. These certificates are passed to each connection instead, so
%% nothing can fall back to the host's.
tls_decode_roots(Pem) ->
    try
        {ok, _} = application:ensure_all_started(public_key),
        Begins = binary:matches(Pem, <<"-----BEGIN ">>),
        Entries = public_key:pem_decode(Pem),
        case Entries of
            [] when Begins =:= [] -> {error, no_certificates};

            %% An entry `pem_decode` did not return is one it could not read,
            %% such as a bundle that was cut short.
            _ when length(Entries) =/= length(Begins) ->
                {error, malformed_bundle};
            _ -> {ok, [decode_root(Entry) || Entry <- Entries]}
        end
    catch _:_ -> {error, malformed_bundle}
    end.

%% One certificate, or a crash that `tls_decode_roots` turns into an error.
decode_root({'Certificate', Der, not_encrypted}) ->
    #cert{der = Der, otp = public_key:pkix_decode_cert(Der, otp)}.

%% Upgrades a connected, passive, raw-mode socket to TLS as a client, and
%% takes the socket over: it is closed on every failure, and on success it
%% belongs to the TLS connection. That connection monitors the calling
%% process from the start of the handshake, and closes the socket when that
%% process dies. It may wait up to five seconds for the peer to close first.
%% The handshake is bounded by `Timeout` milliseconds.
%%
%% Every option that decides what is trusted is written out here, so that
%% verification rests on none of OTP's defaults. There is no argument that
%% weakens it.
%%
%% - `verify_peer` and `cacerts`: only the certificates given, and the
%%   function has no clause for an empty list.
%% - `customize_hostname_check` with the HTTPS rules and
%%   `server_name_indication`: the name that is checked and the name that
%%   is sent are the same argument.
%% - `versions`: TLS 1.2 and 1.3. Cipher suites, groups and signature
%%   algorithms stay at OTP's defaults, which follow its security fixes.
%% - `reuse_sessions` and `session_tickets` off: a resumed session would let
%%   an origin link two lookups made over different circuits.
%% - `log_level` none: OTP logs a refused certificate, and that report holds
%%   the host name, which is the name being looked up.
%% - `send_timeout` on the socket: a peer that stops reading ends a write,
%%   which `ssl:send/2` has no timeout for.
tls_connect(Socket, Host, [_ | _] = Roots, Timeout) ->
    try
        {ok, _} = application:ensure_all_started(ssl),
        ok = inet:setopts(Socket, [{send_timeout, Timeout},
                                   {send_timeout_close, true}]),
        Name = unicode:characters_to_list(Host),
        Match = public_key:pkix_verify_hostname_match_fun(https),
        Options = [{verify, verify_peer},
                   {cacerts, Roots},
                   {server_name_indication, Name},
                   {customize_hostname_check, [{match_fun, Match}]},
                   {versions, ['tlsv1.3', 'tlsv1.2']},
                   {reuse_sessions, false},
                   {session_tickets, disabled},
                   {log_level, none},
                   {active, false},
                   {mode, binary}],
        case ssl:connect(Socket, Options, Timeout) of
            {ok, Tls} -> {ok, Tls};
            {error, Reason} ->
                _ = socket_close(Socket),
                {error, tls_error(Reason)}
        end
    catch _:_ ->
        _ = socket_close(Socket),
        {error, handshake_failed}
    end;
tls_connect(Socket, _Host, _Roots, _Timeout) ->
    _ = socket_close(Socket),
    {error, unknown_authority}.

%% The closed set of handshake errors. OTP reports a certificate for the
%% wrong name under the same alert as a malformed one, so the alert's text
%% is searched for the reason. The text is never returned, and the search
%% only chooses between two errors for a handshake that has already failed.
tls_error(timeout) -> handshake_timed_out;
tls_error({tls_alert, {unknown_ca, _}}) -> unknown_authority;
tls_error({tls_alert, {certificate_expired, _}}) -> certificate_expired;
tls_error({tls_alert, {Alert, Text}})
  when Alert =:= bad_certificate; Alert =:= unsupported_certificate;
       Alert =:= certificate_revoked; Alert =:= certificate_unknown ->
    try string:find(Text, "hostname_check_failed") of
        nomatch -> certificate_refused;
        _ -> hostname_mismatch
    catch _:_ -> certificate_refused
    end;
tls_error(_) -> handshake_failed.

%% Sends all of the data. `send_timeout`, set in `tls_connect/4`, bounds it.
tls_send(Tls, Data) ->
    try ssl:send(Tls, Data) of
        ok -> {ok, nil};
        {error, Reason} -> {error, tls_io_error(Reason)}
    catch _:_ -> {error, socket_failed}
    end.

%% Receives whatever has been decrypted, waiting at most `Timeout`.
tls_recv(Tls, Timeout) ->
    try ssl:recv(Tls, 0, Timeout) of
        {ok, Data} -> {ok, Data};
        {error, Reason} -> {error, tls_io_error(Reason)}
    catch _:_ -> {error, socket_failed}
    end.

%% A failure on an open TLS connection, as a socket error.
tls_io_error(timeout) -> timeout;
tls_io_error(closed) -> closed;
tls_io_error(_) -> socket_failed.

%% Closes the connection. The zero timeout sends the close alert and does
%% not wait for the peer to close its side, which `ssl:close/1` would do
%% for up to five seconds. Every byte that was wanted has been read by now.
tls_close(Tls) ->
    try ssl:close(Tls, 0) of
        _ -> {ok, nil}
    catch _:_ -> {error, nil}
    end.
