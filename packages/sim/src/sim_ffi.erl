%% The VM-level primitives the simulation's runner needs and Gleam cannot
%% express: a quiescence probe over the schedulers, shared counters a
%% process can read without a round trip, a fault table the production
%% hooks read in their own process, the supervisor's child list, and a sink
%% that stands in for `standard_error`. `sim/internal/ffi_vm` is the only
%% caller and says why each one has no pure alternative.
-module(sim_ffi).

-export([term_digest/1, content_digest/1, quiesce/1, quiet_logger/0, restore_logger/1, cells_new/1, cells_get/2, cells_put/3, cells_add/3,
         table_new/0, table_put/3, table_take/2, table_get/2, table_delete/1,
         table_clear/1, table_size/1, table_entries/1, unique/0, os_pid/0,
         monotonic_us/0, registered_role/1, supervisor_children/1,
         install_sink/0, sink_lines/1, uninstall_sink/1, active_tasks/0]).

%% Waits until no process or port but the caller is runnable or running,
%% across three yields in a row, and then confirms it process by process.
%%
%% The scheduler statistics are a hint and never the verdict. They do not
%% count a process while it executes a dirty NIF (every SQLite call, and the
%% code loader's file reads), and they are summed over the run queues
%% without a lock, so a process moving between schedulers can be missed on
%% one read. Under load that can happen on three reads in a row: CI once
%% saw an op process, between a mailbox answer and its next request, read
%% as idle, and virtual time jumped past the request it was about to make.
%%
%% The confirmation reads every process's status and reductions twice, and
%% passes only if every process was waiting in both passes and the two
%% passes are identical. A process that ran between its two reads has more
%% reductions, and a process woken in between by one that then went back
%% to waiting is either still runnable or has run, so a wake-up that lands
%% between two reads of one pass cannot hide. A process spawned or ended
%% in between changes the list. Reading a process's status does not run
%% it, so a quiet VM gives two equal passes. Two passes over every process
%% cost about a millisecond and a half per step; the old confirmation read
%% only the registered processes unless the runner had just killed
%% something, which left out the op processes and the runs' tasks, and that
%% was the gap. Gives up after MaxSpins yields.
quiesce(MaxSpins) -> quiesce(0, 0, MaxSpins).

quiesce(_Stable, Spins, Max) when Spins >= Max -> {error, nil};
quiesce(Stable, Spins, Max) when Stable >= 3 ->
    case confirmed(self()) of
        true -> {ok, Spins};
        false -> erlang:yield(), quiesce(0, Spins + 1, Max)
    end;
quiesce(Stable, Spins, Max) ->
    erlang:yield(),
    case erlang:statistics(total_active_tasks_all) of
        1 -> quiesce(Stable + 1, Spins + 1, Max);
        _ -> quiesce(0, Spins + 1, Max)
    end.

%% Two identical passes in which every process but the caller was waiting.
confirmed(Self) ->
    First = pass(Self),
    First =/= busy andalso First =:= pass(Self).

%% Every other process with its reductions, or `busy` at the first one
%% that is not waiting. A process that has exited reads as `undefined` and
%% is left in the list, so its exit between passes changes the list.
pass(Self) ->
    pass(Self, erlang:processes(), []).

pass(_Self, [], Acc) -> Acc;
pass(Self, [Self | Rest], Acc) -> pass(Self, Rest, Acc);
pass(Self, [P | Rest], Acc) ->
    case erlang:process_info(P, [status, reductions]) of
        [{status, waiting}, {reductions, R}] -> pass(Self, Rest, [{P, R} | Acc]);
        undefined -> pass(Self, Rest, [{P, gone} | Acc]);
        _ -> busy
    end.

active_tasks() -> erlang:statistics(total_active_tasks_all).

cells_new(N) -> atomics:new(N, [{signed, true}]).
cells_get(Ref, I) -> atomics:get(Ref, I).
cells_put(Ref, I, V) -> atomics:put(Ref, I, V), nil.
cells_add(Ref, I, D) -> atomics:add_get(Ref, I, D).

table_new() -> ets:new(sim_faults, [set, public]).
table_put(T, K, V) -> ets:insert(T, {K, V}), nil.
table_size(T) -> ets:info(T, size).
table_entries(T) -> lists:sort(ets:tab2list(T)).
table_take(T, K) ->
    case ets:take(T, K) of
        [{_, V}] -> {ok, V};
        [] -> {error, nil}
    end.
table_get(T, K) ->
    case ets:lookup(T, K) of
        [{_, V}] -> {ok, V};
        [] -> {error, nil}
    end.
table_delete(T) -> ets:delete(T), nil.
table_clear(T) -> ets:delete_all_objects(T), nil.

unique() -> erlang:unique_integer([positive]).
os_pid() -> list_to_binary(os:getpid()).

monotonic_us() -> erlang:monotonic_time(microsecond).

%% The prefix of a process's registered name before the `$` that
%% `process.new_name` appends, or the empty string for an unregistered one.
registered_role(Pid) ->
    case erlang:process_info(Pid, registered_name) of
        {registered_name, Name} ->
            [Prefix | _] = binary:split(atom_to_binary(Name), <<"$">>),
            Prefix;
        _ -> <<>>
    end.

%% The live children of a supervisor, in no particular order.
supervisor_children(Sup) ->
    try supervisor:which_children(Sup) of
        Children -> [Pid || {_, Pid, _, _} <- Children, is_pid(Pid)]
    catch _:_ -> []
    end.

%% Replaces the registered `standard_error` device with a process that
%% answers every output request and keeps the text, so a campaign's daemons
%% log to the run instead of the terminal.
install_sink() ->
    Old = whereis(standard_error),
    Sink = spawn(fun() -> sink_loop([]) end),
    case Old of
        undefined -> ok;
        _ -> unregister(standard_error)
    end,
    register(standard_error, Sink),
    {Old, Sink}.

sink_loop(Acc) ->
    receive
        {io_request, From, Ref, Request} ->
            From ! {io_reply, Ref, ok},
            sink_loop([request_text(Request) | Acc]);
        {lines, From, Ref} ->
            From ! {sink_lines, Ref, lists:reverse(Acc)},
            sink_loop([]);
        stop -> ok
    end.

request_text({put_chars, _Encoding, Chars}) -> unicode:characters_to_binary(Chars);
request_text({put_chars, Chars}) -> unicode:characters_to_binary(Chars);
request_text({put_chars, _Encoding, M, F, A}) ->
    unicode:characters_to_binary(apply(M, F, A));
request_text(_) -> <<>>.

%% Every line the sink has kept since the last call, oldest first.
sink_lines({_Old, Sink}) ->
    Ref = make_ref(),
    Sink ! {lines, self(), Ref},
    receive {sink_lines, Ref, Lines} -> Lines after 5000 -> [] end.

uninstall_sink({Old, Sink}) ->
    try unregister(standard_error) catch _:_ -> ok end,
    case Old of
        undefined -> ok;
        _ -> register(standard_error, Old)
    end,
    Sink ! stop,
    nil.

%% Silences the OTP logger (supervisor and crash reports, weft warnings)
%% and returns the level it had, so a quiet run does not print a report for
%% every process a fault kills.
quiet_logger() ->
    #{level := Level} = logger:get_primary_config(),
    logger:set_primary_config(level, none),
    Level.

restore_logger(Level) -> logger:set_primary_config(level, Level), nil.

%% The SHA-256 of a term's external format, in lowercase hex: a table
%% row's identity for the snapshot.
term_digest(Term) ->
    binary:encode_hex(crypto:hash(sha256, term_to_binary(Term)), lowercase).

%% The SHA-256 of what a closure carries, in lowercase hex, without
%% anything that differs between two runs of one seed. Pids, references and
%% ports become their kind. An atom loses what follows a `$`, which is the
%% unique part of a process name. A fun becomes its module and the values
%% it closed over.
content_digest(Term) ->
    binary:encode_hex(
        crypto:hash(sha256, term_to_binary(content(Term))), lowercase).

content(T) when is_pid(T) -> pid;
content(T) when is_reference(T) -> reference;
content(T) when is_port(T) -> port;
content(T) when is_atom(T) ->
    [Prefix | _] = binary:split(atom_to_binary(T), <<"$">>),
    {atom, Prefix};
content(T) when is_function(T) ->
    {module, Module} = erlang:fun_info(T, module),
    {env, Env} = erlang:fun_info(T, env),
    {function, Module, content(Env)};
content(T) when is_tuple(T) -> {tuple, content(tuple_to_list(T))};
content(T) when is_map(T) ->
    {map, lists:sort([{content(K), content(V)} || {K, V} <- maps:to_list(T)])};
content([H | T]) -> [content(H) | content(T)];
content(T) -> T.
