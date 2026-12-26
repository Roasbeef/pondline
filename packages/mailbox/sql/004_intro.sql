-- Intro queues for named endpoints (ADR-017). kind says what a queue is: 0
-- for an ordinary queue, which every queue before this migration is, and 1
-- for an intro queue. It depends on nothing else in the row. An ordinary
-- queue must have an append hash, and an intro queue must have an empty
-- one, which no capability hashes to. So no capability can append to an
-- intro queue, and changing only the hash cannot change a queue's kind.

ALTER TABLE queues ADD COLUMN kind INTEGER NOT NULL DEFAULT 0
  CHECK (kind IN (0, 1))
  CHECK ((kind = 1) = (length(append_hash) = 0));

-- What an intro queue asks of a proof of work, or NULL if it does not offer
-- one. Only an intro queue may have it. Each later postage method can add a
-- column of its own with the same check, which does not rebuild the table.

ALTER TABLE queues ADD COLUMN intro_difficulty INTEGER
  CHECK (intro_difficulty IS NULL OR kind = 1);

-- An intro queue's key documents: the current one and, during a rotation,
-- its predecessor. One row holds both, so one statement replaces the set
-- and a queue cannot hold three. A queue with no row has never been given a
-- key and is closed to strangers.

CREATE TABLE intro_keys (
  queue_id BLOB NOT NULL PRIMARY KEY
    REFERENCES queues(queue_id) ON DELETE CASCADE,
  current_key BLOB NOT NULL,
  previous_key BLOB
) STRICT;

-- One row for each admitted intro append. It is not tied to the envelope:
-- it outlives an acknowledgment and an expiry, and goes only once it is
-- outside the hourly window, so a proof cannot be spent a second time after
-- its envelope has gone. digest is the whole SHA-256 of the request,
-- envelope_id its first 16 bytes, and deadline the one the first append was
-- accepted with, so a retry gets the same receipt whatever became of the
-- envelope.

CREATE TABLE intro_admissions (
  queue_id BLOB NOT NULL REFERENCES queues(queue_id) ON DELETE CASCADE,
  envelope_id BLOB NOT NULL,
  digest BLOB NOT NULL,
  deadline INTEGER NOT NULL,
  admitted_at INTEGER NOT NULL,
  PRIMARY KEY (queue_id, envelope_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX intro_admissions_by_time ON intro_admissions (admitted_at);

-- The mailbox's one secret and the earliest time intro admission may read,
-- written with the first intro queue. The single permitted id means there
-- can be only one secret. The secret keys the proof-of-work challenges and
-- grants nothing. time_floor is the instant the newest deleted admission
-- row left the window, so a clock set back cannot return to a time when
-- that row would still have been needed.

CREATE TABLE intro_state (
  id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
  mailbox_secret BLOB NOT NULL CHECK (length(mailbox_secret) = 32),
  time_floor INTEGER NOT NULL
) STRICT;
