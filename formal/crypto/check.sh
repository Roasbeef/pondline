#!/usr/bin/env bash
# check.sh: run every model under formal/crypto through ProVerif and judge
# the results against the expectations in the table below.
#
# Usage: formal/crypto/check.sh [-j N] [-k] [name...]
#
#   -j N   run N provers at once (default 2; other work shares the CPU)
#   -k     keep the generated .pv files and prover logs in formal/crypto/out
#   name   run only the named rows of the table
#
# A row names a model: a source file (pairing.pv.in for the handshake,
# ticket.pv.in for the sealed invitation, rendezvous.pv.in for pairing by
# spoken code, intro.pv.in for a request to a named daemon) and a set of cpp
# macros applied to it. Each macro is either an adversary scenario or a deliberate defect in
# the protocol (the source lists both). The expectation is one letter per
# query, in the order the queries appear in the source: T means ProVerif
# must prove the query, F means it must find an attack. A query the prover
# can neither prove nor refute ("cannot be proved") never matches, so an
# inconclusive run fails the gate. Rows whose expectation holds an F are the
# intentionally broken variants (and the scenarios in which a property is
# known not to hold, such as a leaked invitation); a model where no variant
# produces an attack is not trusted, so those F cells are as much a part of
# the gate as the T cells.
#
# Exit status is 0 only when every row matches. Needs proverif (2.05 was
# used) and cpp on PATH; docs/formal/crypto.md says how both were installed.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
jobs=2
keep=0
timeout_s=${PROVERIF_TIMEOUT:-1800}

while getopts "j:k" opt; do
  case $opt in
    j) jobs=$OPTARG ;;
    k) keep=1 ;;
    *) echo "usage: $0 [-j N] [-k] [name...]" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))

command -v proverif >/dev/null || { echo "proverif not on PATH" >&2; exit 2; }
command -v cpp >/dev/null || { echo "cpp not on PATH" >&2; exit 2; }

# source | name | macros | expected
#
# pairing.pv.in, Q1..Q9:
# Q1 SK secret (joiner view)        Q6 inviter authenticates honest joiner
# Q2 first message key secret       Q7 joiner authenticates inviter
# Q3 Hello plaintext secret         Q8 same SK implies same two identities
# Q4 SK secret (inviter view)       Q9 same SK implies same transcript
# Q5 inviter authenticates any joiner
#
# ticket.pv.in, T1..T3:
# T1 invitation secret from the mailbox
# T2 a joiner opens only what the inviter sealed for its ticket
# T3 one blob opens to one invitation under every ticket
#
# rendezvous.pv.in, Q1..Q4 then R1, R2:
# Q1 the code resists offline guessing (weaksecret)
# Q2 the released ticket is secret
# Q3 the inviter releases only to a joiner with the same code and context
# Q4 the joiner accepts only a ticket an inviter with the same code released
# R1 an inviter releases, R2 a joiner accepts: reachability, so F is the
#    expected letter (ProVerif says "false" when it finds the event)
# NO_Q1 drops Q1, so those rows have five letters, Q2 first.
#
# intro.pv.in, S1, S2, A1, O1, H1, M1 then R1:
# S1 the sealed ticket secret is secret, S2 so is the description (both when
#    the request was sealed to an honest daemon's key)
# A1 a Hello accepted for a ticket sealed to an honest key was built by that
#    daemon
# O1 no redemption before approval
# H1 Q seals only to the document that hashes to the record's key_hash
# M1 an opened request that carries an honest ticket is the bytes Q sealed
# R1 an offer accepts an honest daemon's Hello: reachability, so F is
#    expected (it keeps every T above from being vacuous)
table=$(cat <<'EOF'
pairing | base                 |                                             | TTTTTTTTT
pairing | break_dh             | BREAK_DH                                    | TTTTTTTTT
pairing | quantum              | BREAK_DH BREAK_ED                           | TTTTTTTTT
pairing | pq_broken            | BREAK_KEM BREAK_ML                          | TTTTTTTTT
pairing | weak_kem             | WEAK_KEM                                    | TTTTTTTTT
pairing | leak                 | LEAK_INVITATION                             | TTTTFTTTT
pairing | leak_quantum         | LEAK_INVITATION BREAK_DH BREAK_ED           | TTTTFTTTT
pairing | leak_pq_broken       | LEAK_INVITATION BREAK_KEM BREAK_ML          | TTTTFTTTT
pairing | leak_weak_kem        | LEAK_INVITATION WEAK_KEM                    | TTTTFTTTT
pairing | fs_longterm          | REVEAL_LT                                   | TTTTTTTTT
pairing | fs_prekeys           | REVEAL_PREKEYS                              | FFTFTTTTT
pairing | fs_prekeys_leak      | REVEAL_PREKEYS LEAK_INVITATION              | FFFFFTTTT
pairing | lt_before            | REVEAL_LT_BEFORE                            | TTTTTTTTT
pairing | lt_before_leak       | REVEAL_LT_BEFORE LEAK_INVITATION            | TTTFFFTTT
pairing | no_sig_leak          | NO_TRANSCRIPT_SIG LEAK_INVITATION           | TTTTFTTTT
pairing | no_sig_leak_dh       | NO_TRANSCRIPT_SIG LEAK_INVITATION BREAK_DH  | TTTFFFTTT
pairing | no_ct_weak_kem       | NO_CT_IN_SIG WEAK_KEM                       | TTTTFFTTF
pairing | no_ct_weak_kem_kdf   | NO_CT_IN_SIG WEAK_KEM CT_IN_KDF             | TTTTTTTTT
pairing | ed_only_leak_ed      | ONE_HALF_ED LEAK_INVITATION BREAK_ED        | TTTTFTTTT
pairing | ed_only_leak_quantum | ONE_HALF_ED LEAK_INVITATION BREAK_ED BREAK_DH | TTTFFFTTT
pairing | ml_only_leak_pq      | ONE_HALF_ML LEAK_INVITATION BREAK_ML BREAK_KEM | TTTTFTTTT
pairing | ml_only_leak_ml_dh   | ONE_HALF_ML LEAK_INVITATION BREAK_ML BREAK_DH | TTTFFFTTT
pairing | no_ad                | NO_AD                                       | TTTTTTTTT
pairing | no_ad_leak           | NO_AD LEAK_INVITATION                       | TTTTFTFFF
ticket  | ticket_base                 |                                              | TTT
ticket  | ticket_noncommitting        | NONCOMMITTING_AEAD                           | TTT
ticket  | ticket_no_commitment        | NO_COMMITMENT                                | TTT
ticket  | ticket_leak                 | LEAK_TICKET                                  | FFT
ticket  | ticket_leak_noncommitting   | LEAK_TICKET NONCOMMITTING_AEAD               | FFT
ticket  | ticket_leak_nc_no_commit    | LEAK_TICKET NONCOMMITTING_AEAD NO_COMMITMENT | FFF
rendezvous | rv_base              |                                  | TTTTFF
rendezvous | rv_break_dh          | BREAK_DH                         | TTTTFF
rendezvous | rv_break_kem         | BREAK_KEM                        | TTTTFF
rendezvous | rv_break_both        | BREAK_DH BREAK_KEM               | FTTTFF
rendezvous | rv_reveal            | REVEAL_PW                        | FTTTFF
rendezvous | rv_reveal_dh         | REVEAL_PW BREAK_DH               | FTTTFF
rendezvous | rv_reveal_kem        | REVEAL_PW BREAK_KEM              | FTTTFF
rendezvous | rv_reveal_both       | REVEAL_PW BREAK_DH BREAK_KEM     | FFTTFF
rendezvous | rv_parallel_dh       | PARALLEL BREAK_DH                | TTTTFF
rendezvous | rv_parallel_kem      | PARALLEL BREAK_KEM               | FTTTFF
rendezvous | rv_no_kemeleon       | NO_KEMELEON                      | TTTTFF
rendezvous | rv_no_kemeleon_dh    | NO_KEMELEON BREAK_DH             | FTTTFF
rendezvous | rv_no_confirm        | NO_CONFIRM                       | TTFTFF
rendezvous | rv_h_verdict         | H_VERDICT                        | TTTTFF
rendezvous | rv_h_verdict_dh      | H_VERDICT BREAK_DH               | TTTTFF
rendezvous | rv_h_verdict_kem     | H_VERDICT BREAK_KEM              | TTTTFF
rendezvous | rv_no_key2           | NO_KEY2                          | TTTTFF
rendezvous | rv_no_key2_dh        | NO_KEY2 BREAK_DH                 | TFFFFF
rendezvous | rv_no_key1_dh        | NO_KEY1 BREAK_DH                 | TTTTFF
rendezvous | rv_no_key1_kem       | NO_KEY1 BREAK_KEM                | TTTTFF
rendezvous | rv_no_th_dh          | NO_TH BREAK_DH                   | TTTTFF
rendezvous | rv_no_th_kem         | NO_TH BREAK_KEM                  | TTTTFF
rendezvous | rv_no_context        | NO_CONTEXT                       | TTFFFF
rendezvous | rv_oracle_dh         | DH_ORACLE NO_Q1                  | TTTFF
rendezvous | rv_oracle_both       | DH_ORACLE BREAK_KEM              | FTTTFF
rendezvous | rv_oracle_no_kemeleon | DH_ORACLE NO_KEMELEON           | FTTTFF
rendezvous | rv_oracle_no_key2    | DH_ORACLE NO_KEY2                | FTTTFF
rendezvous | rv_oracle_reveal_both | DH_ORACLE REVEAL_PW BREAK_KEM   | FFTTFF
intro   | intro_base                |                                              | TTTTTTF
intro   | intro_break_dh            | BREAK_DH                                     | TTTTTTF
intro   | intro_break_kem           | BREAK_KEM                                    | TTTTTTF
intro   | intro_break_both          | BREAK_DH BREAK_KEM                           | FFFTTFF
intro   | intro_weak_kem            | WEAK_KEM                                     | TTTTTTF
intro   | intro_leak                | LEAK_INTRO                                   | FFFTTFF
intro   | intro_no_hash_check       | NO_HASH_CHECK                                | FFFTFFF
intro   | intro_no_approval         | NO_APPROVAL                                  | TTTFTTF
intro   | intro_unbound             | UNBOUND_COMBINER                             | TTTTTTF
intro   | intro_unbound_dh          | UNBOUND_COMBINER BREAK_DH                    | TTTTTTF
intro   | intro_unbound_kem         | UNBOUND_COMBINER BREAK_KEM                   | TTTTTTF
intro   | intro_unbound_weak_dh     | UNBOUND_COMBINER WEAK_KEM BREAK_DH           | TTTTTTF
intro   | intro_unbound_weak_kem    | UNBOUND_COMBINER WEAK_KEM BREAK_KEM          | TTTTTTF
intro   | intro_no_aad_weak         | UNBOUND_AAD WEAK_KEM                         | TTTTTTF
intro   | intro_unbound_no_aad      | UNBOUND_COMBINER UNBOUND_AAD                 | TTTTTTF
intro   | intro_unbound_no_aad_weak | UNBOUND_COMBINER UNBOUND_AAD WEAK_KEM        | TTTTTFF
EOF
)

out=$(mktemp -d "${TMPDIR:-/tmp}/pondline-formal-crypto.XXXXXX")
if [ "$keep" = 1 ]; then
  out="$here/out"
  rm -rf "$out"
  mkdir -p "$out"
fi

run_one() {
  local source=$1 name=$2 macros=$3 expected=$4
  local defs=()
  for m in $macros; do defs+=("-D$m"); done
  cpp -P -w "${defs[@]}" "$here/$source.pv.in" > "$out/$name.pv"
  local status=0 started=$SECONDS
  timeout "$timeout_s" proverif "$out/$name.pv" > "$out/$name.log" 2>&1 || status=$?
  local elapsed=$((SECONDS - started))
  # One letter per RESULT line, in query order. ProVerif adds a parenthesised
  # "RESULT (but ...)" line after a failed injective query; it is not a query
  # result and is skipped. A log with no RESULT line makes grep exit non-zero;
  # the "|| true" keeps that from ending this function before it names the row.
  local got
  got=$(grep '^RESULT ' "$out/$name.log" | grep -v '^RESULT (' | sed -e 's/.* is true\.$/T/' -e 's/.* is false\.$/F/' -e 's/.* cannot be proved\.$/?/' | tr -d '\n' || true)
  if [ "$status" = 124 ]; then got="${got}(timeout)"; fi
  if [ "$got" = "$expected" ]; then
    echo "ok    $name  $got  ${elapsed}s"
    return 0
  fi
  echo "FAIL  $name  expected $expected got $got  ${elapsed}s  (log: $out/$name.log)"
  return 1
}

names=("$@")
selected=()
while IFS='|' read -r source name macros expected; do
  source=$(echo "$source" | xargs)
  name=$(echo "$name" | xargs)
  macros=$(echo "$macros" | xargs)
  expected=$(echo "$expected" | xargs)
  [ -z "$name" ] && continue
  if [ ${#names[@]} -gt 0 ]; then
    keep_row=0
    for n in "${names[@]}"; do [ "$n" = "$name" ] && keep_row=1; done
    [ "$keep_row" = 1 ] || continue
  fi
  selected+=("$source|$name|$macros|$expected")
done <<< "$table"

failures=0
running=0
pids=()
for row in "${selected[@]}"; do
  IFS='|' read -r source name macros expected <<< "$row"
  run_one "$source" "$name" "$macros" "$expected" &
  pids+=($!)
  running=$((running + 1))
  if [ "$running" -ge "$jobs" ]; then
    wait "${pids[0]}" || failures=$((failures + 1))
    pids=("${pids[@]:1}")
    running=$((running - 1))
  fi
done
for pid in "${pids[@]}"; do
  wait "$pid" || failures=$((failures + 1))
done

if [ "$keep" = 0 ]; then rm -rf "$out"; fi
if [ "$failures" = 0 ]; then
  echo "all ${#selected[@]} models match"
  exit 0
fi
echo "$failures of ${#selected[@]} models did not match" >&2
exit 1
