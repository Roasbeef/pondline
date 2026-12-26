%% EUnit's default per-test timeout is too short for a lookup over Tor,
%% which waits for a bootstrap. A generator (`_test_`) may carry its own
%% timeout, so this one wraps the Gleam body.
-module(daemon_slow_test).

-include_lib("eunit/include/eunit.hrl").

resolver_network_test_() ->
    {timeout, 900, fun() -> 'daemon@resolver_network_test':run() end}.
