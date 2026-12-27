%% The signing half of the simulated DNS zone: ECDSA over P-256 with SHA-256,
%% DNSSEC's algorithm 13 (RFC 6605).
%%
%% crypto:sign/4 draws a fresh nonce for every ECDSA signature, so a run
%% signed with it would not replay byte for byte. Here the nonce is a hash of
%% the secret and the data. OpenSSL still does the curve arithmetic, and the
%% rest is the ECDSA equation. The keys are fake and in the source, so
%% nothing here is constant time and nothing needs to be. Production has no
%% ECDSA signer at all.
-module(sim_zone_ffi).

-export([p256_public/1, p256_sign/2]).

%% The order of the P-256 group (FIPS 186-4, D.1.2.3).
-define(N, 16#FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551).

%% The public key as DNSKEY holds it: x then y, 64 bytes.
p256_public(Secret) -> point(scalar(Secret)).

%% The signature as RRSIG holds it: r then s, 64 bytes.
p256_sign(Secret, Data) ->
    K = scalar(crypto:hash(sha256, <<"nonce", Secret/binary, Data/binary>>)),
    <<X:256, _/binary>> = point(K),
    R = X rem ?N,
    <<Z:256>> = crypto:hash(sha256, Data),
    Inverse = binary:decode_unsigned(crypto:mod_pow(K, ?N - 2, ?N)),
    S = Inverse * (Z + R * scalar(Secret)) rem ?N,
    <<R:256, S:256>>.

%% The generator times a scalar: x then y, 64 bytes.
point(Scalar) ->
    {<<4, Point:64/binary>>, _} =
        crypto:generate_key(ecdh, secp256r1, <<Scalar:256>>),
    Point.

%% 32 bytes as a scalar from 1 to N - 1.
scalar(<<Value:256>>) -> Value rem (?N - 1) + 1.
