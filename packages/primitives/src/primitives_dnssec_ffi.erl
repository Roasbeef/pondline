%% The Erlang shim behind `primitives/dnssec_verifier`: the four OTP crypto
%% calls the DNSSEC chain verifier needs that `primitives_ffi` does not
%% already wrap. SHA-256 reuses `primitives_ffi`.
%%
%% Every verification catches every exception and answers false. The inputs
%% are bytes from a DNSSEC chain, which anyone on the path may have
%% written, and crypto:verify/5 raises (rather than returning false) on a
%% key it cannot load, such as an RSA modulus of the wrong shape or a point
%% that is not on the curve. A raise must read as "this signature does not
%% verify", and must not leave a crash report that echoes the attacker's
%% bytes back.
-module(primitives_dnssec_ffi).

-export([rsa_sha256_verify/4, ecdsa_p256_sha256_verify/3, ed25519_verify/3,
         sha384/1]).

%% RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2, RFC 5702).
%% crypto takes a binary key component as an mpint (a four-byte length
%% prefix), and DNSKEY holds plain big-endian octets (RFC 3110), so both
%% are converted to integers here and no ambiguity is possible.
rsa_sha256_verify(Exponent, Modulus, Data, Signature) ->
    try crypto:verify(rsa, sha256, Data, Signature,
                      [binary:decode_unsigned(Exponent),
                       binary:decode_unsigned(Modulus)])
    of
        true -> true;
        _ -> false
    catch _:_ -> false
    end.

%% ECDSA over P-256 with SHA-256. Point is the uncompressed SEC1 encoding
%% (0x04, x, y) and Signature the DER SEQUENCE of r and s that OpenSSL
%% expects; the Gleam side builds both from the RFC 6605 raw forms.
ecdsa_p256_sha256_verify(Point, Data, Signature) ->
    try crypto:verify(ecdsa, sha256, Data, Signature, [Point, secp256r1]) of
        true -> true;
        _ -> false
    catch _:_ -> false
    end.

%% Ed25519 (RFC 8080), for zones whose operators sign with it. Pondline makes
%% no Ed25519 key or signature of its own (ADR-021), so only verification is
%% bound.
ed25519_verify(Public, Data, Signature)
  when byte_size(Public) =:= 32, byte_size(Signature) =:= 64 ->
    try crypto:verify(eddsa, none, Data, Signature, [Public, ed25519]) of
        true -> true;
        _ -> false
    catch _:_ -> false
    end;
ed25519_verify(_, _, _) -> false.

%% SHA-384, the second DS digest type (RFC 6605 section 2). Total for any
%% binary, so it is not wrapped.
sha384(Data) -> crypto:hash(sha384, Data).
