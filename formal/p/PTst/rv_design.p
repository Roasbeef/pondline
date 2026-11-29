// Rendezvous test cases for the design (ADR-016 as daemon/pairing.gleam,
// daemon/api.gleam and mailbox/service.gleam implement it, with the
// failure count's reserve-before-the-guess design: tRvCfg.reserve). Each
// must pass every monitor it asserts.
//
// Every case asserts monitors 1 to 7 and RvRunsEnd, RvGuessBound at the cap
// itself; the cases with an honest mailbox and a stated outcome assert
// RvOutcomes too. PTst/rv_judge.p holds the same worlds run on the count as
// it was before the reserve design (cxRv*), which must keep failing.

// Two honest daemons, one code, an honest mailbox: both pair.
machine DrvRvHappy {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.expect = true;
      RvLaunch(c);
    }
  }
}

// A busy mailbox and duplicated requests cost retries and no time: the pair
// still forms inside the claimed slot's two minutes.
machine DrvRvBusy {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.fBusy = 3;
      c.fDupReq = 3;
      c.expect = true;
      RvLaunch(c);
    }
  }
}

// Lost requests and answers: each costs a whole call's budget, so a pairing
// may not finish inside its slot; whatever happens is safe, every run ends,
// and m4 is resent with the bytes sealed once.
machine DrvRvLossy {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.fDrop = 3;
      c.fBusy = 2;
      c.fDupReq = 2;
      RvLaunch(c);
    }
  }
}

// Nobody claims the code: the inviter ends never claimed, counting nothing.
machine DrvRvNever {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.joiner = 0;
      c.expect = true;
      RvLaunch(c);
    }
  }
}

// A misheard word: both sides fail confirmation and each counts one.
machine DrvRvMisheard {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.misheard = true;
      c.expect = true;
      RvLaunch(c);
    }
  }
}

// An attacker who overheard the nameplate claims ahead of the joiner and
// plays joiner with a candidate code, or claims and says nothing. The real
// joiner's claim is refused at no cost; the inviter's verdict is the one
// guess, and it is counted.
machine DrvRvAttJoiner {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.atkKnown = 1;
      c.atkProbe = 2;
      c.atkSilent = $;
      RvLaunch(c);
    }
  }
}

// A blind claimer racing the real joiner over three nameplates.
machine DrvRvBlind {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.atkBlind = 3;
      c.fBusy = 1;
      RvLaunch(c);
    }
  }
}

// Expiry and recycling: the joiner arrives on time or after the slot has
// ended; with one nameplate, a second invitation recycles it, so a late
// joiner holding the first code claims the second code's slot. The sweep
// runs when it likes. A third party probes the slots.
machine DrvRvRecycle {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.nPlates = 1;
      c.rounds = 2;
      c.joiner = 3;
      c.overlap = true;
      c.atkProbe = 3;
      c.horizon = 220;
      RvLaunch(c);
    }
  }
}

// An attacker opens slots of its own and waits for a late joiner to claim
// a recycled nameplate, then plays inviter: it reads m3 (a guess against the
// joiner) and spoils the end however suits it. The joiner reserved its row
// before m3 left it, so however the run ends the guess is counted.
machine DrvRvAttInviter {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.nPlates = 1;
      c.joiner = 2;
      c.atkOpen = 3;
      c.horizon = 220;
      RvLaunch(c);
    }
  }
}

// The mailbox is the attacker in the middle: it forges as joiner and as
// inviter, serves two messages at one index and messages out of order,
// holds and loses answers, lies Unauthorized and answers nonsense. Every
// verdict it obtains was reserved for first.
machine DrvRvMitm {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.mitm = true;
      c.mForge = 4;
      c.mHold = 2;
      c.mLie = 2;
      c.mOdd = 2;
      RvLaunch(c);
    }
  }
}

// The failure cap across several runs: an attacker who overhears each
// nameplate claims it first with a candidate. After three failures inside
// the window the daemon refuses codes until the oldest leaves it.
machine DrvRvCap {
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
      RvLaunch(c);
    }
  }
}

// The cap with two invitations open at once, the mailbox playing joiner to
// both: both are admitted below the cap, and the reservation, refused at
// the cap, holds the guesses to the cap itself.
machine DrvRvCapConc {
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
      RvLaunch(c);
    }
  }
}

// Restarts of either daemon mid-run lose the run: nothing is closed by the
// dead process, the slot is left to expire, and the next run starts clean.
// An attacker overhears the nameplate. A reservation was written before
// any verdict, so a restart loses no count and the bound stays the cap.
machine DrvRvRestart {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.rounds = 3;
      c.gap = 2;
      c.joiner = 3;
      c.nCodes = 3;
      c.atkKnown = 1;
      c.restartA = 1;
      c.restartB = 1;
      c.horizon = 300;
      RvLaunch(c);
    }
  }
}

// The mailbox plays joiner to the inviter, delivers its m3 at the end of
// the inviter's last wait, and holds the close until the registry cuts the
// run off (the strategy of cxRvAbandon). The reservation was made on m3's
// arrival, so the deadline takes no count with it.
machine DrvRvLate {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
      c.joiner = 0;
      c.mitm = true;
      c.mForge = 2;
      c.mitmLate = true;
      RvLaunch(c);
    }
  }
}

// An attacker who overheard the nameplate plays joiner to the inviter while
// the network loses closes and the inviter's daemon restarts: a restart
// between the inviter's failed check and the end of its run (the world of
// cxRvCrash) takes no count with it.
machine DrvRvCrash {
  start state S {
    entry {
      var c: tRvCfg;

      c = RvBase();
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

test tcRvHappy [main=DrvRvHappy]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvRvHappy });

test tcRvBusy [main=DrvRvBusy]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvRvBusy });

test tcRvLossy [main=DrvRvLossy]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvLossy });

test tcRvNever [main=DrvRvNever]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvRvNever });

test tcRvMisheard [main=DrvRvMisheard]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd, RvOutcomes in (union PondlineRv, { DrvRvMisheard });

test tcRvAttJoiner [main=DrvRvAttJoiner]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvAttJoiner });

test tcRvBlind [main=DrvRvBlind]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvBlind });

test tcRvRecycle [main=DrvRvRecycle]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvRecycle });

test tcRvAttInviter [main=DrvRvAttInviter]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvAttInviter });

test tcRvMitm [main=DrvRvMitm]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvMitm });

test tcRvCap [main=DrvRvCap]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvCap });

test tcRvConcCap [main=DrvRvCapConc]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvCapConc });

test tcRvRestart [main=DrvRvRestart]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvRestart });

test tcRvLate [main=DrvRvLate]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvLate });

test tcRvCrash [main=DrvRvCrash]:
  assert RvGuessPerCode, RvReleaseConfirmed, RvAcceptReleased, RvFirstClaim, RvIsolation,
    RvSlotLife, RvCounting, RvGuessCounted, RvGuessBound, RvRunsEnd in (union PondlineRv, { DrvRvCrash });
