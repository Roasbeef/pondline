%% Test-only OTP crypto for the DNSSEC verifier's tests in `core`.
%%
%% `core` cannot depend on `primitives` (which depends on it), and the
%% verifier's tests need real RSA, ECDSA and Ed25519 verification to check
%% captured chains, plus Ed25519 signing to build chains of any shape.
%% This module is the smallest bridge: it is never compiled into `src`, so
%% lint R6 (no foreign code in `core`) is untouched, in the same way
%% `core/crypto/fake_suite` reaches `erlang` and `counters` from `test`.
%% The production verifier is `primitives/dnssec_verifier`, and its own
%% tests run the same captured chains through it.
-module(dnssec_test_crypto).

-export([rsa_verify/4, ecdsa_verify/3, ed25519_verify/3,
         ed25519_keypair/0, ed25519_sign/2, sha256/1, sha384/1]).

rsa_verify(Exponent, Modulus, Data, Signature) ->
    try crypto:verify(rsa, sha256, Data, Signature,
                      [binary:decode_unsigned(Exponent),
                       binary:decode_unsigned(Modulus)])
    of true -> true; _ -> false
    catch _:_ -> false
    end.

ecdsa_verify(<<Point:64/binary>>, Data, <<R:256, S:256>>) ->
    try
        Der = public_key:der_encode('ECDSA-Sig-Value',
                                    {'ECDSA-Sig-Value', R, S}),
        crypto:verify(ecdsa, sha256, Data, Der, [<<4, Point/binary>>, secp256r1])
    of true -> true; _ -> false
    catch _:_ -> false
    end;
ecdsa_verify(_, _, _) -> false.

ed25519_verify(Public, Data, Signature) ->
    try crypto:verify(eddsa, none, Data, Signature, [Public, ed25519])
    of true -> true; _ -> false
    catch _:_ -> false
    end.

%% Returns {Public, Secret}.
ed25519_keypair() -> crypto:generate_key(eddsa, ed25519).

ed25519_sign(Secret, Data) -> crypto:sign(eddsa, none, Data, [Secret, ed25519]).

sha256(Data) -> crypto:hash(sha256, Data).

sha384(Data) -> crypto:hash(sha384, Data).
