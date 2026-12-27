%% The loader of the native half of `primitives`: BIP 340 Schnorr signatures
%% from libsecp256k1, built from native/pondline-schnorr (ADR-021).
%%
%% `make schnorr` builds the library into this package's priv directory. If
%% it is missing or cannot be loaded, the VM logs the reason and leaves this
%% module undefined. Nothing falls back to another implementation: signing
%% then fails, and every signature is refused.
%%
%% Only primitives_ffi calls this module.
-module(primitives_schnorr_nif).

-export([public/1, sign/3, verify/3]).
-nifs([public/1, sign/3, verify/3]).
-on_load(load/0).

load() ->
    Path = filename:join(code:priv_dir(primitives), "pondline_schnorr"),
    erlang:load_nif(Path, 0).

public(_Secret) -> erlang:nif_error(not_loaded).

sign(_Secret, _Message, _Aux) -> erlang:nif_error(not_loaded).

verify(_Public, _Message, _Signature) -> erlang:nif_error(not_loaded).
