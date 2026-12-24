CREATE TABLE intro_pins (
  name TEXT NOT NULL PRIMARY KEY,
  record TEXT NOT NULL,
  vouched_by TEXT NOT NULL CHECK (vouched_by IN ('dnssec', 'web-origin')),
  pinned_at INTEGER NOT NULL,
  revision INTEGER NOT NULL CHECK (revision >= 1)
) STRICT;

CREATE TABLE intro_sends (
  seq INTEGER PRIMARY KEY,
  request BLOB NOT NULL UNIQUE,
  invitation BLOB NOT NULL UNIQUE,
  name TEXT NOT NULL,
  record TEXT NOT NULL,
  vouched_by TEXT NOT NULL CHECK (vouched_by IN ('dnssec', 'web-origin')),
  state TEXT NOT NULL CHECK (
    state IN ('preparing', 'sealed', 'sending', 'delivered', 'connected',
              'expired', 'unconfirmed')
  ),
  deadline INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  contact_name TEXT NOT NULL,
  ticket BLOB,
  description BLOB,
  sealed BLOB,
  proofs INTEGER NOT NULL CHECK (proofs >= 0),
  trouble TEXT,
  contact BLOB,
  key TEXT UNIQUE,
  digest BLOB,
  CHECK ((ticket IS NOT NULL) = (state = 'preparing')),
  CHECK ((description IS NOT NULL) = (state = 'preparing')),
  CHECK ((sealed IS NOT NULL) = (state IN ('sealed', 'sending'))),
  CHECK ((contact IS NOT NULL) = (state = 'connected')),
  CHECK ((key IS NULL) = (digest IS NULL))
) STRICT;

CREATE INDEX intro_sends_by_state ON intro_sends (state);

CREATE INDEX intro_sends_by_name ON intro_sends (name, deadline);
