%% Test-only: certificates made for one test, and a stand-in for the sidecar
%% and the web origin behind it, on a real unix socket.
%%
%% Production's TLS runs over the unix socket the sidecar answers on, so the
%% stand-in listens on one, reads the request line, answers `OK`, and then
%% becomes the origin. Nothing of `tor/exit/tls` is replaced by the test.
-module(tor_tls_test_ffi).

-export([certificates/2, root_pem/1, key_pem/1, start_origin/3, next_event/2,
         stop_origin/1, client_ports/1, log_events_during/1, host_roots_file/0, log/2]).

-include_lib("public_key/include/public_key.hrl").

%% A root, an intermediate and a server certificate for `Host`. Validity is
%% `valid`, `expired` or `not_yet_valid`, and applies to the server's.
certificates(Host, Validity) ->
    Alt = #'Extension'{extnID = ?'id-ce-subjectAltName',
                       extnValue = [{dNSName, binary_to_list(Host)}],
                       critical = false},
    Today = calendar:date_to_gregorian_days(date()),
    Day = fun(Offset) -> calendar:gregorian_days_to_date(Today + Offset) end,
    Window = case Validity of
                 valid -> {Day(-2), Day(20)};
                 expired -> {Day(-20), Day(-2)};
                 not_yet_valid -> {Day(2), Day(20)}
             end,
    Key = [{key, {namedCurve, secp256r1}}, {digest, sha256}],
    Chain = #{root => Key, intermediates => [Key],
              peer => [{extensions, [Alt]}, {validity, Window} | Key]},
    #{server_config := Server, client_config := Client} =
        public_key:pkix_test_data(#{server_chain => Chain,
                                    client_chain => Chain}),
    {Server, proplists:get_value(cacerts, Client)}.

%% The root certificates of a set as a PEM bundle.
root_pem({_Server, Roots}) ->
    public_key:pem_encode([{'Certificate', Der, not_encrypted} || Der <- Roots]).

%% A PEM bundle whose one entry is a private key.
key_pem({Server, _Roots}) ->
    {Type, Der} = proplists:get_value(key, Server),
    public_key:pem_encode([{Type, Der, not_encrypted}]).

%% Starts an origin that takes one connection and behaves as `Mode` says.
%% It records what happened as a list of binaries, read with `next_event`.
start_origin(Path, {Server, _Roots}, Mode) ->
    Parent = self(),
    Ref = make_ref(),
    {ok, _} = application:ensure_all_started(ssl),
    Pid = spawn(fun() ->
        Self = self(),
        Say = fun(Event) -> Parent ! {event, Self, Event} end,
        {ok, L} = gen_tcp:listen(0, [binary, {active, false}, {packet, line},
                                     {ifaddr, {local, binary_to_list(Path)}}]),
        Parent ! {Ref, ready},
        {ok, S} = gen_tcp:accept(L),
        {ok, Line} = gen_tcp:recv(S, 0, 5000),
        Say(<<"line ", Line/binary>>),
        ok = inet:setopts(S, [{packet, raw}]),
        origin(Mode, S, Server, Say)
    end),
    receive {Ref, ready} -> Pid after 5000 -> error(origin_not_ready) end.

%% Refuses as the sidecar does.
origin({refuse, Code}, S, _Server, _Say) ->
    ok = gen_tcp:send(S, <<"ERR ", Code/binary, "\n">>),
    gen_tcp:close(S);

%% Reads the first handshake bytes and never answers, then reports the
%% client's close.
origin(stall, S, _Server, Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    {ok, Hello} = gen_tcp:recv(S, 0, 5000),
    Say(<<"hello ", Hello/binary>>),
    Say(await_close(S));

%% Answers the handshake with something that is not TLS.
origin(garbage, S, _Server, Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    {ok, _} = gen_tcp:recv(S, 0, 5000),
    ok = gen_tcp:send(S, <<"HTTP/1.1 400 Bad Request\r\n\r\n">>),
    Say(await_close(S));

%% Closes instead of answering the handshake.
origin(hang_up, S, _Server, _Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    {ok, _} = gen_tcp:recv(S, 0, 5000),
    gen_tcp:close(S);

%% Closes as soon as the exit stream is open, before any handshake.
origin(hang_up_first, S, _Server, Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    ok = gen_tcp:close(S),
    Say(<<"gone">>);

%% Keeps the connection open and never reads or closes it, so the client
%% cannot count on the peer to end anything.
origin(ignore, S, _Server, Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    Say(<<"ignoring">>),
    receive never -> gen_tcp:close(S) end;

%% Completes the handshake and then does one more thing.
origin(Mode, S, Server, Say) ->
    ok = gen_tcp:send(S, <<"OK\n">>),
    Versions = case Mode of
                   {version, V} -> [{versions, [V]}];
                   _ -> []
               end,
    Options = [{active, false}, {mode, binary},
               {log_level, none}] ++ Versions ++ Server,
    case ssl:handshake(S, Options, 5000) of
        {ok, Tls} ->
            {ok, Info} =
                ssl:connection_information(Tls, [protocol, sni_hostname]),
            Name = proplists:get_value(sni_hostname, Info),
            Version = proplists:get_value(protocol, Info),
            Say(list_to_binary(["sni ", Name])),
            Say(<<"version ", (atom_to_binary(Version))/binary>>),
            after_handshake(Mode, Tls, Say);
        {error, _} -> Say(<<"handshake refused">>)
    end.

%% Sends back one request.
after_handshake(Mode, Tls, Say) when Mode =:= echo; element(1, Mode) =:= version ->
    case ssl:recv(Tls, 0, 5000) of
        {ok, Data} ->
            ok = ssl:send(Tls, Data),
            Say(await_tls_close(Tls));
        {error, _} -> Say(<<"closed">>)
    end;

%% Sends part of a body and then nothing.
after_handshake(partial, Tls, Say) ->
    ok = ssl:send(Tls, <<"half">>),
    Say(await_tls_close(Tls));

%% Sends part of a body and then closes.
after_handshake(cut_off, Tls, _Say) ->
    ok = ssl:send(Tls, <<"half">>),
    ssl:close(Tls);

%% Sends until the client stops taking it, and reports how many bytes it
%% accepted.
after_handshake(flood, Tls, Say) ->
    ok = ssl:setopts(Tls, [{send_timeout, 1000}]),
    Sent = flood(Tls, binary:copy(<<0>>, 16384), 0),
    Say(<<"flooded ", (integer_to_binary(Sent))/binary>>).

%% 64 MiB stands for a client that never stops taking bytes.
flood(_Tls, _Chunk, Sent) when Sent > 67108864 -> Sent;
flood(Tls, Chunk, Sent) ->
    case ssl:send(Tls, Chunk) of
        ok -> flood(Tls, Chunk, Sent + byte_size(Chunk));
        {error, _} -> Sent
    end.

%% Reads until the peer closes.
await_close(S) ->
    case gen_tcp:recv(S, 0, 8000) of
        {ok, _} -> await_close(S);
        {error, closed} -> <<"closed">>;
        {error, Reason} -> atom_to_binary(Reason)
    end.

await_tls_close(Tls) ->
    case ssl:recv(Tls, 0, 8000) of
        {ok, _} -> await_tls_close(Tls);
        {error, closed} -> <<"closed">>;
        {error, _} -> <<"not closed">>
    end.

%% The next thing the origin recorded, or an error if there is none in time.
next_event(Pid, Timeout) ->
    receive {event, Pid, Event} -> {ok, Event}
    after Timeout -> {error, nil}
    end.

stop_origin(Pid) ->
    exit(Pid, kill),
    nil.

%% Every socket in the VM that does not belong to the origin.
client_ports(Origin) ->
    [P || P <- erlang:ports(),
          {connected, Owner} <- [erlang:port_info(P, connected)],
          {name, Name} <- [erlang:port_info(P, name)],
          Owner =/= Origin,
          Name =:= "tcp_inet" orelse Name =:= "local_inet"].

%% Runs a function and returns every log event raised meanwhile that the
%% logger's configured level lets through, formatted as text. OTP reports a
%% refused certificate at `notice`, which is the default level.
log_events_during(Run) ->
    Ref = make_ref(),
    ok = logger:add_handler(tor_tls_capture, ?MODULE,
                            #{config => {self(), Ref}}),
    try Run()
    after ok = logger:remove_handler(tor_tls_capture)
    end,
    collect(Ref, []).

collect(Ref, Seen) ->
    receive {Ref, Text} -> collect(Ref, [Text | Seen])
    after 0 -> lists:reverse(Seen)
    end.

%% The host's own bundle, if it has one in a file, to show that the parser
%% reads a real one. Tests never trust it.
host_roots_file() ->
    Files = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"],
    case [B || F <- Files, {ok, B} <- [file:read_file(F)]] of
        [Bundle | _] -> {ok, Bundle};
        [] -> {error, nil}
    end.

%% The capturing log handler's callback.
log(Event, #{config := {Parent, Ref}}) ->
    Text = logger_formatter:format(Event, #{}),
    Parent ! {Ref, unicode:characters_to_binary(Text)}.
