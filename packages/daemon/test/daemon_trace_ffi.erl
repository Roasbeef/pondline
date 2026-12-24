%% Test-only: which files a function reads, seen from outside the code.
%%
%% The resolver must not read the certificate file unless the web origin is
%% allowed. A read whose result is thrown away changes nothing the resolver
%% returns, so it is observed here with the VM's call tracing and needs no
%% hook in the code. The calling process and every process it spawns are
%% traced, which covers the resolver's `weft` workers.
-module(daemon_trace_ffi).

-export([files_read_during/1]).

%% Every path passed to `file:read_file/1`, `file:open/2` or
%% `prim_file:read_file/1` by the function or anything it spawned, in order.
%% One read may appear more than once, because they call one another.
files_read_during(Run) ->
    Self = self(),
    Tracer = spawn_link(fun() -> collect([]) end),
    Functions = [{file, read_file, 1}, {file, open, 2},
                 {prim_file, read_file, 1}],
    [_ = code:ensure_loaded(M) || {M, _, _} <- Functions],
    [1 = erlang:trace_pattern(F, true, [global]) || F <- Functions],
    _ = erlang:trace(Self, true, [call, set_on_spawn, {tracer, Tracer}]),
    try Run()
    after
        _ = erlang:trace(all, false, [call, set_on_spawn]),
        [_ = erlang:trace_pattern(F, false, [global]) || F <- Functions]
    end,

    %% Every trace message sent before this point has now arrived.
    Delivered = erlang:trace_delivered(all),
    receive {trace_delivered, all, Delivered} -> ok end,
    Tracer ! {done, Self},
    receive {read, Paths} -> Paths end.

collect(Seen) ->
    receive
        {trace, _Pid, call, {_Module, _Function, [Path | _]}} ->
            collect([unicode:characters_to_binary(Path) | Seen]);
        {done, From} -> From ! {read, lists:reverse(Seen)}
    end.
