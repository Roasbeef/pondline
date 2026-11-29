// The rendezvous judge: cases that must FAIL. judge.sh runs each and
// requires the checker to report a bug from the named monitor.
//
// - mutRv*: a mutant that reintroduces one real bug, each switched on in a
//   world where the bug matters. Each names the property that must catch
//   it.
// - cxRv*: recalls of the failure count as it was before the reserve
//   design (tRvCfg.reserve false), one per path by which a guess went
//   uncounted or the cap was exceeded (docs/formal/p.md, "What the model
//   found"). They must keep failing; the tcRv* design case named in each
//   comment is the same world with the reserve design, and passes.

// Every case asserts what its world's design case asserts, so the first
// bug P reports also shows no other monitor tripped earlier.

// --------------------------------------------------------------- mutants

// 1. A joiner that steps on a second m2 at index 0 hands the mailbox a
// verdict per m2 it serves.
machine DrvMutRvSecond {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mitm = true;
      c.mForge = 8;
      c.mutSecond = true;
      RvLaunch(c);
    }
  }
}

// 2. The inviter seals m4 whatever confirm_J said.
machine DrvMutRvNoCheck {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.joiner = 0;
      c.atkKnown = 1;
      c.mutNoCheck = true;
      RvLaunch(c);
    }
  }
}

// 2. m4 is sealed again on every send attempt.
machine DrvMutRvReseal {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mutReseal = true;
      RvLaunch(c);
    }
  }
}

// 3. The joiner accepts any well-formed m4.
machine DrvMutRvAcceptAny {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mitm = true;
      c.mForge = 6;
      c.mutAcceptAny = true;
      RvLaunch(c);
    }
  }
}

// 4. A second claim replaces the first.
machine DrvMutRvClaimReplace {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.atkKnown = 1;
      c.mutClaimReplace = true;
      RvLaunch(c);
    }
  }
}

// 5. A fetch returns the reader's own messages.
machine DrvMutRvOwnSide {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mutOwnSide = true;
      RvLaunch(c);
    }
  }
}

// 5. A capability of neither side acts as the opener.
machine DrvMutRvNeither {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.atkProbe = 3;
      c.mutNeither = true;
      RvLaunch(c);
    }
  }
}

// 6. Send and fetch do not check the slot's expiry. A silent claimant
// shortens the slot to two minutes; the inviter keeps polling past them.
machine DrvMutRvNoExpiry {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.joiner = 0;
      c.atkKnown = 1;
      c.atkSilent = true;
      c.sweep = false;
      c.mutNoExpiry = true;
      RvLaunch(c);
    }
  }
}

// 6. A recycled nameplate keeps its old slot's messages.
machine DrvMutRvStalePlate {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.nPlates = 1;
      c.rounds = 2;
      c.mutStalePlate = true;
      RvLaunch(c);
    }
  }
}

// 7. A never-claimed (or stalled) run is counted.
machine DrvMutRvCountAll {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.joiner = 0;
      c.mutCountAll = true;
      RvLaunch(c);
    }
  }
}

// 7. The joiner reports "m3 stored, no m4" as a stall, not the failed
// confirmation it may be.
machine DrvMutRvJoinerNoCount {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.misheard = true;
      c.mutJoinerNoCount = true;
      RvLaunch(c);
    }
  }
}

// 7. The cap is not checked.
machine DrvMutRvNoCap {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.rounds = 6;
      c.gap = 8;
      c.joiner = 0;
      c.nCodes = 6;
      c.atkKnown = 6;
      c.horizon = 400;
      c.mutNoCap = true;
      RvLaunch(c);
    }
  }
}

// 6 and 8. A run with no deadline that retries a slot that is gone. The
// inviter's run is still cut off by the registry's deadline; the joiner's,
// which has no registry, is not: after a misheard word the inviter closes
// and the joiner polls the gone slot for ever.
machine DrvMutRvUnbounded {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.misheard = true;
      c.mutUnbounded = true;
      RvLaunch(c);
    }
  }
}

// 7. A run that gives back its reservation however it ends, so a misheard
// word leaves no row on either side.
machine DrvMutRvRefundAny {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.misheard = true;
      c.mutRefundAny = true;
      RvLaunch(c);
    }
  }
}

// 7. A joiner that reserves only once the mailbox says its m3 is stored.
// The mailbox in the middle holds the verdict from the moment the send
// arrives, and refuses it.
machine DrvMutRvReserveLate {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mitm = true;
      c.mForge = 4;
      c.mHold = 2;
      c.mLie = 2;
      c.mOdd = 2;
      c.mutReserveLate = true;
      RvLaunch(c);
    }
  }
}

// 7. A reservation that is not refused at the cap: with two invitations
// open at once both are admitted below it, and the reservation is what
// should have stopped the second.
machine DrvMutRvNoAtomic {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.rounds = 3;
      c.conc = 2;
      c.gap = 4;
      c.joiner = 0;
      c.nCodes = 6;
      c.mitm = true;
      c.mForge = 12;
      c.horizon = 400;
      c.mutNoAtomic = true;
      RvLaunch(c);
    }
  }
}

// --------------------------------------------- recalls of the old count

// Finding 2. An attacker that plays inviter to a late joiner on a recycled
// nameplate, through an honest mailbox, reads m3 and then ends the joiner's
// run without a count: junk at index 1 is MalformedMessage and a message at
// index 2 is Interfered, both Stalled. Control: tcRvAttInviter.
machine DrvCxRvAttInviter {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.nPlates = 1;
      c.joiner = 2;
      c.atkOpen = 3;
      c.horizon = 220;
      RvLaunch(c);
    }
  }
}

// Findings 1 and 2. The mailbox in the middle with every deviation: it
// holds the joiner's m3 from the moment the send arrives and refuses it
// (Unauthorized or Conflict, both Stalled), or ends the m4 wait with
// interference. Control: tcRvMitm.
machine DrvCxRvMitm {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.mitm = true;
      c.mForge = 4;
      c.mHold = 2;
      c.mLie = 2;
      c.mOdd = 2;
      RvLaunch(c);
    }
  }
}

// Finding 4. The mailbox plays joiner to the inviter, delivers its m3 at
// the last wait's end, and holds the close: the registry's deadline kills
// the run inside its close, before settle_ending records. Control:
// tcRvLate.
machine DrvCxRvAbandon {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.joiner = 0;
      c.mitm = true;
      c.mForge = 2;
      c.mitmLate = true;
      RvLaunch(c);
    }
  }
}

// Finding 4's consequence. The same strategy over four runs inside one
// (lengthened) window: none is counted, so the cap never refuses and the
// guesses exceed it. Control: none of the design cases runs four of these;
// tcRvLate shows each is counted under the reserve design.
machine DrvCxRvPastCap {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.joiner = 0;
      c.rounds = 4;
      c.nCodes = 6;
      c.window = 400;
      c.horizon = 400;
      c.mitm = true;
      c.mForge = 8;
      c.mitmLate = true;
      RvLaunch(c);
    }
  }
}

// Finding 3. An attacker who overheard the nameplate plays joiner to the
// inviter; the network loses the inviter's close, and the daemon restarts
// while the close waits out its call: the run dies between its failed check
// and settle_ending's record. Control: tcRvCrash.
machine DrvCxRvCrash {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.joiner = 0;
      c.rounds = 3;
      c.gap = 2;
      c.atkKnown = 3;
      c.fDrop = 4;
      c.restartA = 3;
      c.horizon = 300;
      RvLaunch(c);
    }
  }
}

// Finding 5. Two invitations open at once: the cap is checked only when a
// run starts, so both are admitted while the count is below it, and the
// guesses reach the cap less one plus two. Control: tcRvConcCap, where the
// reservation is refused at the cap.
machine DrvCxRvConc {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.reserve = false;
      c.rounds = 3;
      c.conc = 2;
      c.gap = 4;
      c.joiner = 0;
      c.nCodes = 6;
      c.mitm = true;
      c.mForge = 12;
      c.horizon = 400;
      RvLaunch(c);
    }
  }
}

test mutRvSecond [main=DrvMutRvSecond]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvSecond });

test mutRvNoCheck [main=DrvMutRvNoCheck]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvNoCheck });

test mutRvReseal [main=DrvMutRvReseal]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvReseal });

test mutRvAcceptAny [main=DrvMutRvAcceptAny]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvAcceptAny });

test mutRvClaimReplace [main=DrvMutRvClaimReplace]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvClaimReplace });

test mutRvOwnSide [main=DrvMutRvOwnSide]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvOwnSide });

test mutRvNeither [main=DrvMutRvNeither]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvNeither });

test mutRvNoExpiry [main=DrvMutRvNoExpiry]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvNoExpiry });

test mutRvStalePlate [main=DrvMutRvStalePlate]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvStalePlate });

test mutRvCountAll [main=DrvMutRvCountAll]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvCountAll });

test mutRvJoinerNoCount [main=DrvMutRvJoinerNoCount]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvJoinerNoCount });

test mutRvNoCap [main=DrvMutRvNoCap]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvNoCap });

test mutRvUnbounded [main=DrvMutRvUnbounded]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvUnbounded });

test mutRvRefundAny [main=DrvMutRvRefundAny]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvRefundAny });

test mutRvReserveLate [main=DrvMutRvReserveLate]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvReserveLate });

test mutRvNoAtomic [main=DrvMutRvNoAtomic]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvNoAtomic });

test cxRvAttInviter [main=DrvCxRvAttInviter]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvCxRvAttInviter });

test cxRvMitm [main=DrvCxRvMitm]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvCxRvMitm });

test cxRvAbandon [main=DrvCxRvAbandon]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvCxRvAbandon });

test cxRvCrash [main=DrvCxRvCrash]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvCxRvCrash });

test cxRvPastCap [main=DrvCxRvPastCap]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvCxRvPastCap });

test cxRvConc [main=DrvCxRvConc]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvCxRvConc });

// 8. The world of mutRvUnbounded with RvSlotLife left out, so the joiner
// that polls a gone slot for ever is caught as a run that never ends.
test mutRvForever [main=DrvMutRvUnbounded]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvMutRvUnbounded });
