-module(support_ffi).
-export([millisecond/0, http_exchange/3, file_mode/1, getenv/1,
         make_scratch_dir/0, remove_dir/1, capture_start/0,
         capture_stop/0, crypto_calls/1, occurs/2]).

%% The atom `millisecond`, which Gleam cannot build without making an atom.
millisecond() -> millisecond.

%% Sends `Raw` to 127.0.0.1:`Port` and reads until the server closes the
%% connection, which every response promises to do. Returns the status, the
%% headers with lower-cased names, and the body. A server that neither
%% answers nor closes within `TimeoutMs` is an error.
http_exchange(Port, Raw, TimeoutMs) ->
    case gen_tcp:connect({127, 0, 0, 1}, Port, [binary, {active, false}], 5000) of
        {ok, Socket} ->
            _ = gen_tcp:send(Socket, Raw),
            Result = recv_all(Socket, <<>>, TimeoutMs),
            _ = gen_tcp:close(Socket),
            case Result of
                {ok, Bytes} -> parse_response(Bytes);
                error -> {error, nil}
            end;
        {error, _} ->
            {error, nil}
    end.

recv_all(Socket, Acc, TimeoutMs) ->
    case gen_tcp:recv(Socket, 0, TimeoutMs) of
        {ok, Data} -> recv_all(Socket, <<Acc/binary, Data/binary>>, TimeoutMs);
        {error, closed} -> {ok, Acc};
        {error, _} -> error
    end.

parse_response(Bytes) ->
    case binary:split(Bytes, <<"\r\n\r\n">>) of
        [Head, Body] ->
            [StatusLine | HeaderLines] = binary:split(Head, <<"\r\n">>, [global]),
            [_Version, Status | _] = binary:split(StatusLine, <<" ">>, [global]),
            Headers = [split_header(Line) || Line <- HeaderLines],
            {ok, {binary_to_integer(Status), Headers, Body}};
        _ ->
            {error, nil}
    end.

split_header(Line) ->
    [Name, Value] = binary:split(Line, <<":">>),
    {string:lowercase(Name), string:trim(Value)}.

%% The permission bits of a file.
file_mode(Path) ->
    {ok, Info} = file:read_file_info(Path),
    element(8, Info) band 8#777.

%% The value of an environment variable, if it is set.
getenv(Name) ->
    case os:getenv(binary_to_list(Name)) of
        false -> {error, nil};
        Value -> {ok, list_to_binary(Value)}
    end.

%% A short path under /tmp: a unix socket path is limited to about 100
%% bytes, and the platform temp directory can already use most of that.
make_scratch_dir() ->
    Leaf = "m" ++ os:getpid() ++ "-" ++ integer_to_list(erlang:unique_integer([positive])),
    Primary = "/tmp/" ++ Leaf,
    case file:make_dir(Primary) of
        ok -> list_to_binary(Primary);
        {error, _} ->
            Base = case os:getenv("TMPDIR") of false -> "build"; V -> string:trim(V, trailing, "/") end,
            Fallback = Base ++ "/" ++ Leaf,
            ok = filelib:ensure_dir(Fallback),
            ok = file:make_dir(Fallback),
            list_to_binary(Fallback)
    end.

remove_dir(Dir) ->
    _ = file:del_dir_r(binary_to_list(Dir)),
    nil.

%% Runs `Body` and counts its calls to the two primitives postage is made
%% of, with the VM's own call counters. A module must be loaded before a
%% counter can be set on it.
crypto_calls(Body) ->
    {module, primitives} = code:ensure_loaded(primitives),
    Counted = [{primitives, sha256, 1}, {primitives, hmac_sha256, 2}],
    [1 = erlang:trace_pattern(F, true, [call_count]) || F <- Counted],
    Answer = Body(),
    [Hashes, Macs] =
        [element(2, erlang:trace_info(F, call_count)) || F <- Counted],
    [erlang:trace_pattern(F, false, [call_count]) || F <- Counted],
    {Answer, Hashes, Macs}.

%% Whether `Part` occurs anywhere in `Whole`.
occurs(Whole, Part) -> binary:match(Whole, Part) =/= nomatch.

%% Collects everything written to standard error, so a test can read what
%% the mailbox logged. `capture_stop` puts the original back. The same as
%% the daemon's `daemon_test_ffi`, which a package cannot share.
capture_start() ->
    Original = whereis(standard_error),
    Collector = spawn(fun() -> collect(<<>>) end),
    unregister(standard_error),
    register(standard_error, Collector),
    persistent_term:put({?MODULE, original}, Original),
    nil.

capture_stop() ->
    Original = persistent_term:get({?MODULE, original}),
    Collector = whereis(standard_error),
    unregister(standard_error),
    register(standard_error, Original),
    Collector ! {done, self()},
    receive {captured, Bytes} -> Bytes after 5000 -> <<>> end.

collect(Acc) ->
    receive
        {io_request, From, ReplyAs, Request} ->
            Text = request_text(Request),
            From ! {io_reply, ReplyAs, ok},
            collect(<<Acc/binary, Text/binary>>);
        {done, Caller} ->
            Caller ! {captured, Acc}
    end.

request_text({put_chars, _Encoding, Chars}) -> to_text(Chars);
request_text({put_chars, _Encoding, Module, Function, Args}) ->
    to_text(apply(Module, Function, Args));
request_text(_) -> <<>>.

to_text(Chars) ->
    case unicode:characters_to_binary(Chars) of
        Text when is_binary(Text) -> Text;
        _ -> <<>>
    end.
