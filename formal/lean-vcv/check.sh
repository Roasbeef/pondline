#!/usr/bin/env bash
# check.sh: the gate for the VCVio proofs (docs/formal/lean-vcv.md).
#
# Usage: formal/lean-vcv/check.sh
#
# 1. Refuses any proof escape hatch in the sources here: `sorry`, `admit`, a
#    declared `axiom`, `native_decide`, `implemented_by` or `@[extern`.
# 2. Fetches Mathlib's prebuilt files (`lake exe cache get`, which needs
#    cache.mathlib.org) and builds the games, together with the shared room
#    specification from ../lean, under VCVio's toolchain.
# 3. Prints the axioms of every main theorem (Axioms.lean) and fails unless
#    each depends only on propext, Classical.choice and Quot.sound.
#
# A cold run downloads about 5 GB and takes a few minutes; a warm one, under
# a minute.
set -euo pipefail
cd "$(dirname "$0")"

echo "== escape hatches"
if grep -nE '\bsorry\b|\badmit\b|^[[:space:]]*(private[[:space:]]+)?axiom[[:space:]]|native_decide|implemented_by|@\[extern' \
	Security.lean Security/*.lean Axioms.lean; then
	echo "check.sh: a proof escape hatch is present" >&2
	exit 1
fi

echo "== mathlib cache"
lake exe cache get

echo "== lake build"
lake build

echo "== axioms"
axioms=$(lake env lean Axioms.lean)
printf '%s\n' "$axioms"
expected=$(grep -c '^#print axioms' Axioms.lean)
reported=$(printf '%s\n' "$axioms" | grep -c "depends on axioms\|does not depend on any axioms" || true)
if [ "$reported" -ne "$expected" ]; then
	echo "check.sh: $expected theorems listed, $reported reported" >&2
	exit 1
fi
if printf '%s\n' "$axioms" | grep 'depends on axioms' |
	sed 's/.*depends on axioms: \[\(.*\)\]/\1/' | tr ',' '\n' | tr -d ' ' |
	grep -vxE 'propext|Classical\.choice|Quot\.sound'; then
	echo "check.sh: a theorem depends on a non-standard axiom" >&2
	exit 1
fi
