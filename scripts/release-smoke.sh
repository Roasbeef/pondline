#!/usr/bin/env bash
#
# Prove a built (or installed) Pondline release runs on its own: one
# mailbox and two daemons on loopback, paired, one message sent and
# received, then a spoken-code pairing (ADR-016) of a third daemon, then a
# misheard code refused, then the refusals that protect published names
# (ADR-017), everything through the release's launchers in an environment
# with no Erlang, Gleam, Rust or Homebrew reachable.
#
#   scripts/release-smoke.sh                  # build/release/<platform>/pondline
#   scripts/release-smoke.sh --release DIR    # another release tree
#   scripts/release-smoke.sh --installed PREFIX
#                                             # the launchers make install put
#                                             # in PREFIX/bin, and their tree
#
# What it checks, in order, one line each:
#
#   1. the tree: BUILD names a version and commit, and no build-time
#      package (parrot, gleam_httpc, inets) shipped (ADR-007);
#   2. `pondline --version` and `mailbox --version` report exactly BUILD's
#      identity, and the sidecar starts;
#   3. the bundled VM loads the bundled OpenSSL, which is >= 3.5 and runs an
#      ML-KEM-1024 round trip (the reason it is bundled, ADR-002/003). It
#      also has every algorithm the DNSSEC verifier needs, because step 10
#      cannot show that: a chain whose root is not trusted is refused before
#      any signature is checked;
#   4. `mailbox grant` twice and `mailbox serve` on loopback;
#   5. two `pondline daemon --carrier loopback` against it, and `health`
#      reporting the build identity;
#   6. pairing: A invites with a ticket (and writes the file), B redeems
#      the ticket from standard input (ADR-009), A approves, both become
#      active;
#   7. B sends one payload from standard input, A receives the same bytes;
#   8. spoken-code pairing: a third daemon C, which has paired with nobody,
#      joins A by a code. A runs `invite create --code --auto-approve` in the
#      background, the script reads the code from its private output file,
#      C redeems it from standard input, both commands exit 0, both sides
#      list the other as active and C's payload reaches A byte for byte;
#   9. a misheard code: with one word replaced, both sides exit 5
#      (confirmation_failed) and neither gains a contact;
#  10. published names, refusals only: a daemon with a loopback mailbox
#      will neither publish a name nor send a request to one. A fourth
#      daemon D, whose mailbox is an onion, refuses a chain whose only
#      fault is that its root is not the real one. Each exits 5 with its
#      own message and saves nothing;
#  11. every process stops on SIGTERM.
#
# Step 10 doesn't pair by name. A release publishes only onion mailboxes and
# trusts only the real DNS root, and no setting changes either, so pairing by
# name needs Tor and a signed domain. The daemon's tests and the simulation
# pair by name with a test root, in process. D never touches the network:
# scripts/smoke/idle-sidecar.sh stands in for its Tor sidecar.
#
# The spoken code is a secret (the words are the PAKE password). It travels
# from A's output file to C's standard input through a shell variable, is
# never printed, never in argv, and is sed out of any file shown on failure.
#
# Every program runs under `env -i` with PATH=/usr/bin:/bin, so neither an
# installed Erlang nor anything from Homebrew can stand in for the bundle.
# The whole run is bounded by SMOKE_TIMEOUT seconds (default 180); on
# expiry, or any failure, everything started is killed and the temporary
# directory removed.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
REL="$ROOT/build/release/$PLATFORM/pondline"
PONDLINE=""
MAILBOX=""
TIMEOUT=${SMOKE_TIMEOUT:-180}

while [ $# -gt 0 ]; do
  case "$1" in
    --release) shift; REL=${1:?--release needs a directory} ;;
    --installed)
      shift
      PREFIX=${1:?--installed needs a prefix}
      REL="$PREFIX/lib/pondline/current"
      PONDLINE="$PREFIX/bin/pondline"
      MAILBOX="$PREFIX/bin/pondline-mailbox"
      ;;
    *) echo "release-smoke: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

[ -d "$REL" ] || { echo "release-smoke: no release at $REL (run make release)" >&2; exit 1; }
REL=$(cd "$REL" && pwd -P)
PONDLINE=${PONDLINE:-$REL/bin/pondline}
MAILBOX=${MAILBOX:-$REL/bin/mailbox}

# ------------------------------------------------------------------ output

START=$SECONDS

step() { printf '[%3ds] %s\n' $((SECONDS - START)) "$*"; }
die() {
  printf '[%3ds] FAIL %s\n' $((SECONDS - START)) "$*" >&2
  exit 1
}

# ----------------------------------------------------------------- cleanup

# A short directory: a Unix socket path is limited to about 100 bytes.
T=$(cd "$(mktemp -d /tmp/rwsmoke.XXXXXX 2>/dev/null || mktemp -d "${TMPDIR%/}/rws.XXXXXX")" && pwd -P)
PIDS=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  kill "$WATCHDOG" 2>/dev/null || true
  for pid in $PIDS; do kill -TERM "$pid" 2>/dev/null || true; done
  sleep 1
  for pid in $PIDS; do kill -KILL "$pid" 2>/dev/null || true; done
  if [ "$status" -ne 0 ]; then
    for log in "$T"/*.log; do
      [ -f "$log" ] && { echo "--- $(basename "$log")" >&2; tail -n 20 "$log" >&2; }
    done
  fi
  rm -rf "$T"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 124' TERM
trap 'exit 130' INT

# The deadline. The watchdog signals this shell, then every child it has,
# so a hung foreground command does not keep the trap from running.
# The sleep's output goes nowhere: killing the subshell orphans it, and an
# orphan holding this script's stdout would keep a pipe reader (| tail,
# $(...), CI capture) waiting the full timeout after a pass.
(
  sleep "$TIMEOUT" >/dev/null 2>&1
  echo "release-smoke: timed out after ${TIMEOUT}s" >&2
  kill -TERM $$ 2>/dev/null
  pkill -TERM -P $$ 2>/dev/null
) &
WATCHDOG=$!

# Run a command scrubbed: no PATH entry that holds erl, gleam, cargo or
# anything from Homebrew, and no inherited Erlang or OpenSSL variables.
scrubbed() {
  env -i HOME="$T" PATH=/usr/bin:/bin "$@"
}

# Start a scrubbed background program with its own log; its pid is in
# LAST_PID. `env` is the background command itself, not a call to
# `scrubbed`: a function run with & gets a subshell that forks the program
# as its child, and signalling the subshell would leave the VM running.
# Here env execs the launcher, which execs the VM, so the pid is the VM's.
spawn() {
  local log=$1
  shift
  env -i HOME="$T" PATH=/usr/bin:/bin "$@" >"$T/$log" 2>&1 &
  LAST_PID=$!
  PIDS="$PIDS $LAST_PID"
}

# Poll a command until it succeeds, for at most `limit` seconds.
wait_for() {
  local limit=$1
  shift
  local deadline=$((SECONDS + limit))
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.2
  done
}

# A process that exited stays a zombie until this shell reaps it, so
# "stopped" means gone or a zombie, not merely unsignalable.
stopped() {
  local state
  state=$(ps -o stat= -p "$1" 2>/dev/null) || return 0
  case $state in Z*) return 0 ;; *) return 1 ;; esac
}

# A background command whose output files are private (0600), for programs
# that print a secret. Standard input is this function's own, so a caller
# feeds it with a here-string; its pid is in LAST_PID. The files exist
# before the command runs so they never have a wider mode.
spawn_private() {
  local out=$1 err=$2
  shift 2
  (umask 077; : >"$T/$out"; : >"$T/$err")
  (umask 077; exec env -i HOME="$T" PATH=/usr/bin:/bin "$@") \
    >"$T/$out" 2>"$T/$err" <&0 &
  LAST_PID=$!
  PIDS="$PIDS $LAST_PID"
}

# Wait for a spawn_private command to exit within `limit` seconds and leave
# its exit status in RC. On expiry it is killed and the run fails: a hang
# here is a failure, not a stalled CI job.
await_exit() {
  local pid=$1 limit=$2 what=$3
  if ! wait_for "$limit" stopped "$pid"; then
    kill -KILL "$pid" 2>/dev/null || true
    fail_with_files "$what did not finish within ${limit}s"
  fi
  RC=0
  wait "$pid" || RC=$?
  PIDS=${PIDS/ $pid/}
}

# The code's spelling, kept out of every message. `die` prints no file; this
# one shows the private output files with the code sed out of them.
CODE=""
HEARD=""
fail_with_files() {
  printf '[%3ds] FAIL %s\n' $((SECONDS - START)) "$1" >&2
  local f
  for f in "$T"/code-*.out "$T"/code-*.err; do
    [ -f "$f" ] || continue
    echo "--- $(basename "$f") (code redacted)" >&2
    # An unset pattern would be `s//<code>/`, which matches nothing useful
    # and errors, so an unset code is replaced by one that cannot occur.
    tail -n 20 "$f" | sed -e "s/${CODE:-@none@}/<code>/g" -e "s/${HEARD:-@none@}/<code>/g" >&2
  done
  exit 1
}

pondline() { scrubbed "$PONDLINE" "$@"; }
mailbox() { scrubbed "$MAILBOX" "$@"; }

# --------------------------------------------------------------- 1. tree

step "release: $REL"
# A distribution Erlang lives in /usr/bin, which the scrubbed PATH keeps.
# That is only worth a note: the launchers name the VM by BINDIR and never
# search PATH, which the VM's own command line shows.
if found=$(scrubbed sh -c 'command -v erl || command -v gleam || command -v cargo'); then
  step "note: the scrubbed PATH has $found; the launchers do not use PATH"
fi

[ -f "$REL/BUILD" ] || die "no BUILD file"
VERSION=$(sed -n 's/^version=//p' "$REL/BUILD")
COMMIT=$(sed -n 's/^commit=//p' "$REL/BUILD")
[ -n "$VERSION" ] && [ -n "$COMMIT" ] || die "BUILD lacks a version or commit"

for name in parrot gleam_httpc inets; do
  if compgen -G "$REL/lib/$name" >/dev/null || compgen -G "$REL/lib/$name-*" >/dev/null; then
    die "$name shipped in lib/"
  fi
done
step "ok   tree: $VERSION $COMMIT, no parrot, gleam_httpc or inets"

# ------------------------------------------------------------ 2. identity

want="pondline $VERSION (commit $COMMIT)"
got=$(pondline --version) || die "pondline --version failed"
[ "$got" = "$want" ] || die "pondline --version said '$got', want '$want'"

want="mailbox $VERSION (commit $COMMIT)"
got=$(mailbox --version) || die "mailbox --version failed"
[ "$got" = "$want" ] || die "mailbox --version said '$got', want '$want'"

# The sidecar serves its owner over standard input and exits cleanly when
# that closes, so an empty stdin is a full start and stop, which also
# proves its bundled libraries resolve.
scrubbed "$REL/bin/pondline-tor" --state-dir "$T/tor" </dev/null >/dev/null 2>&1 \
  || die "the sidecar does not start"
step "ok   --version of both launchers is the BUILD identity; the sidecar starts"

# -------------------------------------------------------------- 3. crypto

# The bundled VM with the launchers' environment. An ML-KEM-1024 key pair,
# an encapsulation and a decapsulation must agree, which no OpenSSL older
# than 3.5 can do. Then the Schnorr NIF, which every pairing signs with: a
# fresh key signs, the signature verifies, and it does not verify for
# another message (ADR-021).
ERTS_BIN=$(echo "$REL"/erts-*/bin)
kem=$(scrubbed OPENSSL_CONF=/dev/null OPENSSL_MODULES="$REL/lib/ossl-modules" \
  ROOTDIR="$REL" BINDIR="$ERTS_BIN" EMU=beam PROGNAME=erl ERL_CRASH_DUMP_SECONDS=0 \
  "$ERTS_BIN/erlexec" -boot "$REL/bin/no_dot_erlang" -noshell -noinput -eval '
    [{_, _, Version}] = crypto:info_lib(),
    true = lists:member(mlkem1024, proplists:get_value(kems, crypto:supports())),
    [] = [rsa, ecdsa, eddsa] -- crypto:supports(public_keys),
    [] = [sha256, sha384] -- crypto:supports(hashs),
    [] = [secp256r1, ed25519] -- crypto:supports(curves),
    {Public, Secret} = crypto:generate_key(mlkem1024, []),
    {Shared, Ciphertext} = crypto:encapsulate_key(mlkem1024, Public),
    Shared = crypto:decapsulate_key(mlkem1024, Secret, Ciphertext),
    Key = crypto:strong_rand_bytes(32),
    {ok, SchnorrPublic} = primitives_ffi:schnorr_public(Key),
    {ok, Signature} = primitives_ffi:schnorr_sign(Key, <<"smoke">>, crypto:strong_rand_bytes(32)),
    true = primitives_ffi:schnorr_verify(SchnorrPublic, <<"smoke">>, Signature),
    false = primitives_ffi:schnorr_verify(SchnorrPublic, <<"smoky">>, Signature),
    io:format("~s", [Version]),
    halt().' 2>&1) || die "the crypto check failed in the bundled VM: $kem"
step "ok   bundled crypto: $kem, ML-KEM-1024 round trip, Schnorr signature, DNSSEC algorithms present"

# ------------------------------------------------------------- 4. mailbox

spawn mailbox.log "$MAILBOX" serve --db "$T/mailbox.db"
wait_for 30 grep -q '^listening ' "$T/mailbox.log" || die "the mailbox did not listen"
ADDR=$(sed -n 's/^listening //p' "$T/mailbox.log" | head -n 1)
GRANT_A=$(mailbox grant --db "$T/mailbox.db" --queues 20 --mailbox "$ADDR" --token) || die "grant A --token"
case "$GRANT_A" in plg1*) ;; *) die "grant --token printed no plg1 token" ;; esac
mailbox grant --db "$T/mailbox.db" --queues 20 --out "$T/b.cap" >/dev/null || die "grant B"
step "ok   mailbox: listening on $ADDR (default port 0), plg1 grant + file grant issued"

# ------------------------------------------------------------- 5. daemons

# A uses default $HOME/.pondline via `pondline init --stdin` + zero-flag `pondline daemon`;
# B uses explicit --state-dir, --mailbox and --provision-file.
printf '%s\n' "$GRANT_A" | pondline init --carrier loopback --stdin >/dev/null || die "pondline init A"
unset GRANT_A
mkdir -m 700 "$T/b"
spawn "daemon-a.log" "$PONDLINE" daemon
spawn "daemon-b.log" "$PONDLINE" daemon --state-dir "$T/b" \
  --mailbox "$ADDR" --provision-file "$T/b.cap" --carrier loopback
for side in a b; do
  wait_for 30 grep -q '^ready ' "$T/daemon-$side.log" || die "daemon $side did not start"
done

health=$(pondline health) || die "health failed"
echo "$health" | grep -qx "version=$VERSION" || die "health lacks version=$VERSION: $health"
echo "$health" | grep -qx "commit=$COMMIT" || die "health lacks commit=$COMMIT: $health"
step "ok   two daemons ready (A via ~/.pondline init + bare daemon); health reports $VERSION $COMMIT"

# ------------------------------------------------------------- 6. pairing

# The ticket is a bearer secret: it goes from A's standard output to B's
# standard input and is never printed or put in argv.
TICKET=$(pondline invite create --description "agent B" \
  --budget 10 --out "$T/invite.bin" --ticket 2>/dev/null) || die "invite create --ticket"
case "$TICKET" in
  pl1*) ;;
  *) die "invite create --ticket printed no ticket" ;;
esac
[ -s "$T/invite.bin" ] || die "invite create --ticket --out wrote no file"
printf '%s\n' "$TICKET" | pondline invite accept --state-dir "$T/b" --ticket \
  --stdin --description "agent A" --budget 10 >/dev/null || die "invite accept --ticket"
unset TICKET

contact_on() {
  pondline contacts list --state-dir "$1" | awk -v phase="$2" '$2 == phase {print $1; exit}'
}
pending() { [ -n "$(contact_on "$T/.pondline" pending_approval)" ]; }
active() { [ -n "$(contact_on "$T/.pondline" active)" ] && [ -n "$(contact_on "$T/b" active)" ]; }

wait_for 60 pending || die "A never saw B's accept"
pondline contact approve --contact "agent B" >/dev/null || die "approve by petname"
wait_for 60 active || die "the pairing did not become active on both sides"
A_SEES_B=$(contact_on "$T/.pondline" active)
B_SEES_A=$(contact_on "$T/b" active)
step "ok   paired (approved by petname): A sees B as $A_SEES_B, B sees A as $B_SEES_A"

# ------------------------------------------------------------- 7. message

PAYLOAD="smoke $VERSION $COMMIT $$"
printf '%s' "$PAYLOAD" | pondline send --state-dir "$T/b" --contact "agent A" --stdin \
  >/dev/null || die "send by petname"
got=$(pondline receive --contact "agent B" --raw --wait 30 2>"$T/receive.err") \
  || die "receive by petname"
[ "$got" = "$PAYLOAD" ] || die "A received '$got', B sent '$PAYLOAD'"
MB_STATUS=$(mailbox status --db "$T/mailbox.db" --json) || die "mailbox status --json"
echo "$MB_STATUS" | grep -q '"grants":2' || die "mailbox status missing grants=2: $MB_STATUS"
step "ok   B sent ${#PAYLOAD} bytes by petname; A received same bytes; mailbox status verified"

# ------------------------------------------- 8. spoken-code pairing

# C has paired with nobody, so this is a first pairing between A and C, and
# it is the same mailbox. C is set up as B is, with a file grant.
mailbox grant --db "$T/mailbox.db" --queues 20 --out "$T/c.cap" >/dev/null || die "grant C"
mkdir -m 700 "$T/c"
spawn "daemon-c.log" "$PONDLINE" daemon --state-dir "$T/c" \
  --mailbox "$ADDR" --provision-file "$T/c.cap" --carrier loopback
wait_for 30 grep -q '^ready ' "$T/daemon-c.log" || die "daemon c did not start"

# `invite create --code` prints the code alone on standard output the moment
# the daemon answers, then keeps running until the pairing ends. The script
# reads that one line and keeps it in a variable only.
spawn_private code-a.out code-a.err "$PONDLINE" invite create \
  --description "agent C" --budget 10 --auto-approve --code </dev/null
INVITE_PID=$LAST_PID
wait_for 30 grep -q . "$T/code-a.out" || fail_with_files "invite create --code printed no code within 30s"
CODE=$(head -n 1 "$T/code-a.out")
printf '%s\n' "$CODE" | grep -Eq '^[0-9]{6}-[a-z]+-[a-z]+-[a-z]+$' \
  || fail_with_files "invite create --code printed something that is not a code"

spawn_private code-c.out code-c.err "$PONDLINE" invite accept --state-dir "$T/c" \
  --code --stdin --description "agent A" --budget 10 <<<"$CODE"
await_exit "$LAST_PID" 90 "invite accept --code"
[ "$RC" -eq 0 ] || fail_with_files "invite accept --code exited $RC, want 0"
await_exit "$INVITE_PID" 60 "invite create --code"
[ "$RC" -eq 0 ] || fail_with_files "invite create --code exited $RC, want 0"

phase_of() {
  pondline contacts list --state-dir "$1" | awk -v name="$2" '
    index($0, name) { for (i = 1; i <= NF; i++) if ($i == "active" || $i == "pending_approval") { print $i; exit } }'
}
code_active() {
  [ "$(phase_of "$T/.pondline" "agent C")" = active ] && [ "$(phase_of "$T/c" "agent A")" = active ]
}
wait_for 60 code_active || fail_with_files "the spoken-code pairing did not become active on both sides"

CODE_PAYLOAD="smoke code $VERSION $COMMIT $$"
printf '%s' "$CODE_PAYLOAD" | pondline send --state-dir "$T/c" --contact "agent A" --stdin \
  >/dev/null || die "send by petname from C"
got=$(pondline receive --contact "agent C" --raw --wait 30 2>"$T/receive-c.err") \
  || die "receive from C by petname"
[ "$got" = "$CODE_PAYLOAD" ] || die "A received '$got' from C, C sent '$CODE_PAYLOAD'"
step "ok   spoken code: A and C paired (auto-approved, both exit 0, both active); C sent ${#CODE_PAYLOAD} bytes, A received same bytes"

# ------------------------------------------------------- 9. misheard code

# A fresh code, and the joiner types the last word wrong: another word that
# is on the BIP-39 list, so the local decoder accepts it and the mismatch
# is found by the PAKE, which is the case confirmation_failed is for.
contacts_count() { pondline contacts list --state-dir "$1" | wc -l | tr -d ' '; }
A_BEFORE=$(contacts_count "$T/.pondline")
C_BEFORE=$(contacts_count "$T/c")

spawn_private code-a2.out code-a2.err "$PONDLINE" invite create \
  --description "agent C2" --budget 10 --auto-approve --code </dev/null
INVITE_PID=$LAST_PID
wait_for 30 grep -q . "$T/code-a2.out" || fail_with_files "second invite create --code printed no code within 30s"
CODE=$(head -n 1 "$T/code-a2.out")
LAST_WORD=${CODE##*-}
WRONG=abandon
[ "$LAST_WORD" != "$WRONG" ] || WRONG=ability
HEARD="${CODE%-*}-$WRONG"
[ "$HEARD" != "$CODE" ] || fail_with_files "could not derive a misheard code"

spawn_private code-c2.out code-c2.err "$PONDLINE" invite accept --state-dir "$T/c" \
  --code --stdin --description "agent A2" --budget 10 <<<"$HEARD"
await_exit "$LAST_PID" 90 "invite accept --code with a misheard code"
[ "$RC" -eq 5 ] || fail_with_files "misheard accept exited $RC, want 5"
await_exit "$INVITE_PID" 60 "invite create --code after a misheard accept"
[ "$RC" -eq 5 ] || fail_with_files "invite create after a misheard accept exited $RC, want 5"

[ "$(contacts_count "$T/.pondline")" = "$A_BEFORE" ] || fail_with_files "A gained a contact from a misheard code"
[ "$(contacts_count "$T/c")" = "$C_BEFORE" ] || fail_with_files "C gained a contact from a misheard code"
CODE=""
HEARD=""
step "ok   misheard code: both sides exit 5 (confirmation_failed), no new contact on either"

# ------------------------------------------------------ 10. name refusals

SMOKE="$ROOT/scripts/smoke"
NAME=smoke@example.com

# Runs a command that the daemon must refuse: exit 5, with `text` in what it
# says. The text matters, because exit 5 alone could be another refusal.
refused() {
  local what=$1 text=$2
  shift 2
  RC=0
  pondline "$@" >"$T/refused.out" 2>&1 || RC=$?
  [ "$RC" -eq 5 ] || die "$what exited $RC, want 5: $(cat "$T/refused.out")"
  grep -qF -- "$text" "$T/refused.out" \
    || die "$what was refused for another reason: $(cat "$T/refused.out")"
}

# A list that must be empty. The command has to succeed, so that a daemon
# that does not answer cannot pass for one that saved nothing.
saved_nothing() {
  local what=$1 key=$2
  shift 2
  got=$(pondline "$@" --json) || die "$what failed"
  printf '%s' "$got" | tr -d '[:space:]' | grep -qF "\"$key\":[]" \
    || die "$what is not empty: $got"
}

refused "name create with a loopback mailbox" \
  "a published name needs an onion mailbox" \
  name create --name "$NAME"
saved_nothing "A's name show" names name show

refused "intro request with a loopback mailbox" \
  "a request to a published name needs an onion mailbox" \
  intro request "$NAME" --description "smoke" --budget 10 \
  --chain-file "$SMOKE/untrusted.chain"
saved_nothing "A's intro sent" requests intro sent

# D's mailbox is a made-up onion that is never contacted. D starts although
# Tor never connects, and a supplied chain is checked without Tor.
ONION=tnznpjescywabmxxwcoccrrjxswuiduqbhjc4gvoyenlqnnannttf5ad.onion
cp "$SMOKE/idle-sidecar.sh" "$T/idle-sidecar"
chmod 700 "$T/idle-sidecar"
mailbox grant --db "$T/mailbox.db" --queues 20 --out "$T/d.cap" >/dev/null || die "grant D"
mkdir -m 700 "$T/d"
spawn "daemon-d.log" "$PONDLINE" daemon --state-dir "$T/d" \
  --mailbox "$ONION:9000" --provision-file "$T/d.cap" --carrier tor \
  --tor-bin "$T/idle-sidecar"
wait_for 30 grep -q '^ready ' "$T/daemon-d.log" || die "daemon d did not start"

refused "intro request with an untrusted chain" \
  "the chain does not start at a root key this release trusts" \
  intro request "$NAME" --state-dir "$T/d" --description "smoke" --budget 10 \
  --chain-file "$SMOKE/untrusted.chain"
saved_nothing "D's intro sent" requests intro sent --state-dir "$T/d"
step "ok   names: loopback mailboxes and an untrusted chain refused (exit 5), nothing saved"

# ---------------------------------------------------------------- 11. stop

for pid in $PIDS; do kill -TERM "$pid"; done
for pid in $PIDS; do
  wait_for 10 stopped "$pid" || die "process $pid did not stop on SIGTERM"
done
PIDS=""

# The pids above are the VMs only if the launchers exec'd all the way down;
# a VM still running under this run's directory means one did not.
if ps -axww -o command= | grep -F -- "$T/" | grep -v grep >/dev/null; then
  die "a process using $T outlived the stop"
fi
step "ok   mailbox and all four daemons stopped on SIGTERM"
step "PASS release smoke ($((SECONDS - START))s)"
