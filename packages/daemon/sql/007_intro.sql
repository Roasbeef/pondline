CREATE TABLE intro_names (
  queue BLOB NOT NULL PRIMARY KEY,
  name TEXT NOT NULL,
  approval TEXT NOT NULL CHECK (approval IN ('operator', 'auto')),
  state TEXT NOT NULL CHECK (state IN ('live', 'removing')),
  mailbox TEXT NOT NULL,
  read_capability BLOB NOT NULL,
  admin_capability BLOB NOT NULL,
  current_pair BLOB NOT NULL,
  current_since INTEGER NOT NULL,
  previous_pair BLOB,
  previous_since INTEGER,
  revision INTEGER NOT NULL,
  settled INTEGER NOT NULL,
  overlap_left INTEGER,
  auto_since INTEGER NOT NULL,
  auto_used INTEGER NOT NULL,
  CHECK ((previous_pair IS NULL) = (previous_since IS NULL)),
  CHECK (settled >= 0 AND settled <= revision)
) STRICT;

CREATE UNIQUE INDEX intro_names_live ON intro_names (name)
  WHERE state = 'live';

CREATE TABLE intro_requests (
  seq INTEGER PRIMARY KEY,
  locator BLOB NOT NULL UNIQUE,
  request BLOB NOT NULL UNIQUE,
  queue BLOB NOT NULL,
  name TEXT NOT NULL,
  state TEXT NOT NULL CHECK (
    state IN ('pending', 'approved', 'redeemed', 'declined', 'failed',
              'expired')
  ),
  deadline INTEGER NOT NULL,
  keep_until INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  ticket BLOB,
  description BLOB,
  contact_description TEXT,
  budget INTEGER,
  contact BLOB,
  CHECK ((ticket IS NOT NULL) = (state IN ('pending', 'approved'))),
  CHECK ((description IS NOT NULL) = (state IN ('pending', 'approved'))),
  CHECK ((contact IS NOT NULL) = (state = 'redeemed')),
  CHECK (state NOT IN ('approved', 'redeemed')
         OR (contact_description IS NOT NULL AND budget IS NOT NULL))
) STRICT;

CREATE INDEX intro_requests_by_state ON intro_requests (state, queue);

CREATE TABLE intro_floor (
  id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
  floor INTEGER NOT NULL
) STRICT;

INSERT INTO intro_floor (id, floor) VALUES (1, 0);
