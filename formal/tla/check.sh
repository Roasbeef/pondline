#!/bin/sh
# Translates the PlusCal models and runs TLC on every configuration, then
# compares each result with what that configuration is meant to show. A
# model of the current design must pass; a mutant must fail on the named
# invariant; the pre-ef9d5c2 fetcher must fail its liveness property
# (closed_queue_unacked); and each RendezvousGuessPre* recall, the failure
# accounting as it was before reserve-before-the-guess, must fail on the
# invariant that found it. Rendezvous.tla, RendezvousGuess.tla,
# IntroRequest.tla and IntroAdmission.tla are plain TLA+ and need no
# translation.
#
# The two Intro specs model named intro endpoints (ADR-017). Their rows also
# hold these kinds of configuration:
# - *Reach* must fail on a "this never happens" invariant or property. That
#   proves the design configurations reach the state it names.
# - IntroAdmissionPreNoFloor is the recall of the bug that the time floor
#   fixed. It must fail on SpentOnce.
# - IntroRequestOverlapStrict and IntroRequestSealsRepeat are the current
#   code, not mutants. They must fail on a rule that the code does not
#   keep. docs/formal/tla.md explains each.
#   A change to the code that makes one of them pass must move it to "pass".
# - IntroRequestLiveNoTick and IntroRequestLiveNoBudget each remove one
#   assumption that the liveness property needs, so they must fail.
# - IntroRequestMutRedeemPending and IntroAdmissionMutSetFloor are mutants
#   that nothing can observe, and they must pass.
#
# Anything else (an unexpected violation, a deadlock, a TLC error) fails
# the script. So does an exit code from TLC that does not match its output.
#
# Usage: formal/tla/check.sh [config ...]
# TLA2TOOLS names the jar (default ~/tools/tla2tools.jar) and
# TLC_WORKERS the worker count (default 2).

set -u

jar=${TLA2TOOLS:-$HOME/tools/tla2tools.jar}
workers=${TLC_WORKERS:-2}
here=$(cd "$(dirname "$0")" && pwd)
meta=$(mktemp -d "${TMPDIR:-/tmp}/pondline-tla.XXXXXX")
trap 'rm -rf "$meta"' EXIT INT TERM

cd "$here" || exit 2

# Each line: spec, configuration, expected result. The expected result is
# "pass", "liveness" (a temporal property is violated), or the name of the
# invariant or the action property that must be violated.
plan='
Scheduler Scheduler pass
Scheduler SchedulerCopies pass
Scheduler SchedulerLive pass
Scheduler SchedulerMutBatch NoDoubleSend
Scheduler SchedulerMutBatchOwner OneOwner
Scheduler SchedulerMutBatchStale NoStaleRelease
Scheduler SchedulerMutAnyEnd NoDoubleSend
Scheduler SchedulerMutImmediate HeldUntilTick
Scheduler SchedulerMutStorm NoBusyLoop
Scheduler SchedulerMutSticky liveness
Scheduler SchedulerMutPlan SendCommitted
Fetcher Fetcher pass
Fetcher FetcherMutBeforeAck liveness
Fetcher FetcherMutBeforeAckRest NothingOwedAtRest
Fetcher FetcherMutNoDrain NothingOwedAtRest
Fetcher FetcherMutDrainOnly liveness
Fetcher FetcherMutBatch NoAckBeforeCommit
Fetcher FetcherMutBatchStore StoreAckConsistent
Rendezvous Rendezvous pass
Rendezvous RendezvousPlates pass
Rendezvous RendezvousLive pass
Rendezvous RendezvousMutReplace FirstClaimStands
Rendezvous RendezvousMutUnchecked PlateUnique
Rendezvous RendezvousMutNoCap LiveCap
Rendezvous RendezvousMutNoExpiry NoUseAfterExpiry
Rendezvous RendezvousMutOrphan MessagesStayInSlot
Rendezvous RendezvousMutGoneRetry liveness
RendezvousGuess RendezvousGuess pass
RendezvousGuess RendezvousGuessFaults pass
RendezvousGuess RendezvousGuessFaultsParallel pass
RendezvousGuess RendezvousGuessPreJoinerSend GuessCounted
RendezvousGuess RendezvousGuessPreJoinerInterfere GuessCounted
RendezvousGuess RendezvousGuessPreInviterCrash GuessCounted
RendezvousGuess RendezvousGuessPreInviterAbandon GuessCounted
RendezvousGuess RendezvousGuessPreParallel GuessBound
RendezvousGuess RendezvousGuessMutSplit GuessBound
RendezvousGuess RendezvousGuessMutRefundAny GuessCounted
RendezvousGuess RendezvousGuessMutNoRefund PairedLeavesNoRow
RendezvousGuess RendezvousGuessMutAnyStep OneStepPerIndex
IntroRequest IntroRequest pass
IntroRequest IntroRequestOverlap pass
IntroRequest IntroRequestAuto pass
IntroRequest IntroRequestJunk pass
IntroRequest IntroRequestTwo pass
IntroRequest IntroRequestSeals pass
IntroRequest IntroRequestLive pass
IntroRequest IntroRequestOverlapStrict GetBlobWhileApproved
IntroRequest IntroRequestLateInvite pass
IntroRequest IntroRequestEarlyInvite pass
IntroRequest IntroRequestSealsRepeat NoRepeatReaccept
IntroRequest IntroRequestLiveNoTick liveness
IntroRequest IntroRequestLiveNoBudget liveness
IntroRequest IntroRequestMutTicketAny GetBlobAfterApproval
IntroRequest IntroRequestMutAutoStaffed ApprovedByChoice
IntroRequest IntroRequestMutLateApprove ApprovedInTime
IntroRequest IntroRequestMutSplitRedeem ContactWithRedeemed
IntroRequest IntroRequestMutRedeemAny ContactWithRedeemed
IntroRequest IntroRequestMutRedeemAgain OneContact
IntroRequest IntroRequestMutNoContactLookup OneOpenContact
IntroRequest IntroRequestMutLateJoin ContactBeforeExpiry
IntroRequest IntroRequestMutTickApproved OnlyOutcomeEnds
IntroRequest IntroRequestMutDeclineApproved OnlyOutcomeEnds
IntroRequest IntroRequestMutRemoveApproved OnlyOutcomeEnds
IntroRequest IntroRequestMutJudgeEarly FailedForCause
IntroRequest IntroRequestMutUnreachedEarly FailedForCause
IntroRequest IntroRequestMutAckFirst AckOnlySettled
IntroRequest IntroRequestMutAckRemoved AckOnlySettled
IntroRequest IntroRequestMutNoFloor NoReaccept
IntroRequest IntroRequestMutDeleteOnly DeletedCovered
IntroRequest IntroRequestMutNoKeepLonger NoReaccept
IntroRequest IntroRequestMutSetFloor FloorRises
IntroRequest IntroRequestMutNoRoomCheck PendingBound
IntroRequest IntroRequestMutStoreRemoved NoPendingRemoved
IntroRequest IntroRequestMutRemoveOnly NoPendingRemoved
IntroRequest IntroRequestMutForgetRepeat FinishedStays
IntroRequest IntroRequestMutParallel GetBlobWhileApproved
IntroRequest IntroRequestMutNeverOver liveness
IntroRequest IntroRequestMutRedeemPending pass
IntroRequest IntroRequestMutLateContact ContactBeforeDeadline
IntroRequest IntroRequestReachRedeemed NeverRedeemed
IntroRequest IntroRequestReachDeclined NeverDeclined
IntroRequest IntroRequestReachFailed NeverFailed
IntroRequest IntroRequestReachExpired NeverExpired
IntroRequest IntroRequestReachDeletedSetBack NeverDeletedSetBack
IntroRequest IntroRequestReachRepeated NeverRepeated
IntroRequest IntroRequestReachRepeatedUnsent NeverRepeatedUnsent
IntroRequest IntroRequestReachOverlap NeverOverlap
IntroRequest IntroRequestReachLateCommit NeverLateCommit
IntroRequest IntroRequestReachFull NeverFull
IntroRequest IntroRequestReachRemovedWhileRedeeming NeverRemovedWhileRedeeming
IntroRequest IntroRequestReachRemovedWithBatch NeverRemovedWithBatch
IntroRequest IntroRequestReachJunkAcked NeverJunkAcked
IntroRequest IntroRequestReachHandRedeemed NeverHandRedeemed
IntroRequest IntroRequestReachFailedWithContact NeverFailedWithContact
IntroRequest IntroRequestReachKeptLonger NeverKeptLonger
IntroAdmission IntroAdmission pass
IntroAdmission IntroAdmissionThree pass
IntroAdmission IntroAdmissionPending pass
IntroAdmission IntroAdmissionStored pass
IntroAdmission IntroAdmissionPreNoFloor SpentOnce
IntroAdmission IntroAdmissionMutSweepKeepsFloor SpentOnce
IntroAdmission IntroAdmissionMutAppendKeepsFloor SpentOnce
IntroAdmission IntroAdmissionMutFloorInMemory FloorRises
IntroAdmission IntroAdmissionMutFloorInMemorySpent SpentOnce
IntroAdmission IntroAdmissionMutFloorToClock FloorFromRow
IntroAdmission IntroAdmissionMutSetFloor pass
IntroAdmission IntroAdmissionMutShortWindow SpentOnce
IntroAdmission IntroAdmissionMutThreeEpochs SpentOnce
IntroAdmission IntroAdmissionMutUnbound SpentOnce
IntroAdmission IntroAdmissionMutRowWithEnvelope SpentOnce
IntroAdmission IntroAdmissionMutNoRowCheck SpentOnce
IntroAdmission IntroAdmissionMutNoRate HourlyCount
IntroAdmission IntroAdmissionMutPastOnly HourlyWindow
IntroAdmission IntroAdmissionMutNoPending PendingAtAppend
IntroAdmission IntroAdmissionMutNoCapacity StoredBound
IntroAdmission IntroAdmissionMutRetryCounts SlotStoresRequest
IntroAdmission IntroAdmissionMutRetryExtends ReceiptStable
IntroAdmission IntroAdmissionMutSplitAdmit StoredStays
IntroAdmission IntroAdmissionMutNoTombstone NoEarlyReadmit
IntroAdmission IntroAdmissionMutTombEarly NoEarlyReadmit
IntroAdmission IntroAdmissionReachOnlyFloor NeverOnlyFloor
IntroAdmission IntroAdmissionReachRateFull NeverRateFull
IntroAdmission IntroAdmissionReachRateFullAhead NeverRateFullAhead
IntroAdmission IntroAdmissionReachPendingFull NeverPendingFull
IntroAdmission IntroAdmissionReachStoredFull NeverStoredFull
IntroAdmission IntroAdmissionReachRowOnly NeverRowOnly
IntroAdmission IntroAdmissionReachTombOnly NeverTombOnly
IntroAdmission IntroAdmissionReachReadmitted NeverReadmitted
IntroAdmission IntroAdmissionReachOverPending NeverOverPending
IntroAdmission IntroAdmissionReachOverInRealTime NeverOverInRealTime
IntroAdmission IntroAdmissionReachReadmittedInTime NeverReadmittedInTime
'

# A name that is not in the plan would run nothing, which would look like a
# pass.
for name in "$@"; do
    if ! echo "$plan" | grep -Eq "^[A-Za-z]+ $name [A-Za-z]+\$"; then
        echo "check.sh: no configuration is named $name"
        exit 2
    fi
done

for spec in Scheduler Fetcher; do
    if ! java -cp "$jar" pcal.trans -nocfg "$spec.tla" > "$meta/$spec.pcal" 2>&1; then
        cat "$meta/$spec.pcal"
        echo "FAIL: PlusCal translation of $spec.tla"
        exit 1
    fi
    rm -f "$spec.old"
done

# TLC writes a trace-exploration spec (*_TTrace_*.tla and .bin) beside the
# model for every violation, unless it is told not to. Older builds, such as
# 2.19, write one only when asked to, and refuse this option.
no_te=-noGenerateSpecTE
if java -cp "$jar" tlc2.TLC $no_te 2>&1 | grep -q 'unrecognized option'; then
    no_te=
fi

# What TLC concluded, from its output.
classify() {
    if grep -q '^Error: Invariant .* is violated' "$1"; then
        sed -n 's/^Error: Invariant \(.*\) is violated.*/\1/p' "$1" | head -1
    elif grep -q '^Error: Action property .* is violated' "$1"; then
        sed -n 's/^Error: Action property \(.*\) is violated.*/\1/p' "$1" | head -1
    elif grep -Eq 'Temporal properties were violated|Temporal property .* was violated' "$1"; then
        echo liveness
    elif grep -q 'Deadlock reached' "$1"; then
        echo deadlock
    elif grep -q 'Model checking completed. No error has been found.' "$1"; then
        echo pass
    else
        echo error
    fi
}

# The loop runs in a subshell of the pipeline; it marks its own end, so a
# loop that dies part way (a signal, a killed TLC) cannot read as green.
echo "$plan" | { while read -r spec cfg expect; do
    [ -z "$spec" ] && continue

    # Run only the configurations named on the command line, if any.
    if [ $# -gt 0 ]; then
        wanted=no
        for name in "$@"; do
            [ "$name" = "$cfg" ] && wanted=yes
        done
        [ "$wanted" = no ] && continue
    fi

    out="$meta/$cfg.out"
    java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers "$workers" \
        $no_te -metadir "$meta/$cfg" -config "$cfg.cfg" \
        "$spec.tla" > "$out" 2>&1
    rc=$?

    # The exit code must agree with the output: 0 for a search that
    # finished, 12 or 13 for a violation. A TLC that was killed, or that
    # printed a result and then failed, is an error.
    got=$(classify "$out")
    case "$got/$rc" in
        pass/0) grep -q ' 0 states left on queue' "$out" || got=unfinished ;;
        pass/* | deadlock/* | error/*) got="$got(exit=$rc)" ;;
        */12 | */13) ;;
        *) got="$got(exit=$rc)" ;;
    esac
    states=$(sed -n 's/.* \([0-9][0-9]*\) distinct states found.*/\1/p' "$out" | tail -1)
    depth=$(sed -n 's/^The depth of the complete state graph search is \([0-9]*\).*/\1/p' "$out" | tail -1)
    trace=$(grep -c '^State [0-9]*:' "$out")
    time=$(sed -n 's/^Finished in \(.*\) at.*/\1/p' "$out" | tail -1)

    if [ "$got" = "$expect" ]; then
        verdict=ok
    else
        verdict=FAIL
    fi

    if [ "$got" = pass ]; then
        detail="distinct=$states depth=$depth"
    else
        detail="distinct=$states depth=$depth trace=$trace"
    fi

    printf '%-4s %-34s expect=%-18s got=%-18s %s time=%s\n' \
        "$verdict" "$cfg" "$expect" "$got" "$detail" "$time"

    if [ "$verdict" = FAIL ]; then
        grep -E '^Error|violated|Deadlock' "$out" | head -5
        echo FAIL > "$meta/failed"
    fi
done; touch "$meta/complete"; }

if [ ! -f "$meta/complete" ]; then
    echo "check.sh: the run did not reach its last configuration"
    exit 1
fi

if [ -f "$meta/failed" ]; then
    echo "check.sh: at least one configuration did not give its expected result"
    exit 1
fi

echo "check.sh: every configuration gave its expected result"
