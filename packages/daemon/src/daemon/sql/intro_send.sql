-- The requester's state (ADR-017): the pin it keeps for each name, and the
-- requests it sends. The schema's CHECKs hold the erasure rule. The ticket
-- and the description exist only until the request is sealed, and the
-- sealed bytes only until it is delivered, connected or over. A request's
-- sealed bytes are written once, by SealIntroSend, and read once, by
-- IntroSendSealed. Every state changes in a statement that names the states
-- it may change from, so a lost race changes nothing and returns no row.

-- name: IntroPin :many
SELECT name, record, vouched_by, pinned_at, revision FROM intro_pins
WHERE name = ?;

-- name: PutIntroPin :exec
INSERT INTO intro_pins (name, record, vouched_by, pinned_at, revision)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (name) DO UPDATE SET
  record = excluded.record, vouched_by = excluded.vouched_by,
  pinned_at = excluded.pinned_at, revision = excluded.revision;

-- name: InsertIntroSend :exec
INSERT INTO intro_sends
  (request, invitation, name, record, vouched_by, state, deadline,
   created_at, contact_name, ticket, description, proofs, key, digest)
VALUES (?, ?, ?, ?, ?, 'preparing', ?, ?, ?, ?, ?, 0, ?, ?);

-- One request, by its identifier or by its idempotency key. A null argument
-- matches nothing. No query but the two that need them selects a secret.

-- name: FindIntroSend :many
SELECT request, invitation, name, record, vouched_by, state, deadline,
       created_at, contact_name, proofs, trouble, contact, digest
FROM intro_sends
WHERE request = sqlc.narg(request) OR key = sqlc.narg(key);

-- Whether a request to this name exists whose deadline has not come. It
-- refuses a repeat that has no key.

-- name: LiveIntroSend :many
SELECT request FROM intro_sends
WHERE name = sqlc.arg(name) AND deadline > sqlc.arg(now)
LIMIT 1;

-- The operator's list, the unfinished ones first and then the newest.

-- name: IntroSends :many
SELECT request, invitation, name, record, vouched_by, state, deadline,
       created_at, contact_name, proofs, trouble, contact, digest
FROM intro_sends
ORDER BY state NOT IN ('preparing', 'sealed', 'sending'), seq DESC
LIMIT ? OFFSET ?;

-- The requests with a step to take. A preparing one has none until its
-- queue exists, which is when its offer opens.

-- name: OpenIntroSends :many
SELECT intro_sends.request AS request
FROM intro_sends JOIN offers ON offers.invitation = intro_sends.invitation
WHERE intro_sends.state IN ('sealed', 'sending')
   OR (intro_sends.state = 'preparing' AND offers.phase = 'open')
ORDER BY intro_sends.seq;

-- What a preparing request needs to store its invitation and to be sealed.

-- name: IntroSendParts :many
SELECT intro_sends.ticket AS ticket, intro_sends.description AS description,
       offers.file AS file, offers.inbox AS inbox
FROM intro_sends JOIN offers ON offers.invitation = intro_sends.invitation
WHERE intro_sends.request = ? AND intro_sends.state = 'preparing'
  AND offers.phase = 'open';

-- name: SealIntroSend :many
UPDATE intro_sends
SET state = 'sealed', sealed = ?, ticket = NULL, description = NULL,
    trouble = NULL
WHERE request = ? AND state = 'preparing'
RETURNING request;

-- name: BeginIntroSend :many
UPDATE intro_sends SET state = 'sending'
WHERE request = ? AND state = 'sealed'
RETURNING request;

-- name: IntroSendSealed :many
SELECT sealed FROM intro_sends
WHERE request = ? AND state IN ('sealed', 'sending');

-- name: CountIntroProof :many
UPDATE intro_sends SET proofs = proofs + 1
WHERE request = sqlc.arg(request) AND state IN ('sealed', 'sending')
  AND proofs < sqlc.arg(most)
RETURNING proofs;

-- An answer to an append may arrive after the deadline has ended the
-- request. It settles what was unconfirmed.

-- name: DeliverIntroSend :many
UPDATE intro_sends SET state = 'delivered', sealed = NULL, trouble = NULL
WHERE request = ? AND state IN ('sending', 'unconfirmed')
RETURNING request;

-- name: NoteIntroSendTrouble :exec
UPDATE intro_sends SET trouble = ?
WHERE request = ? AND state IN ('preparing', 'sealed', 'sending');

-- The stranger's Hello consumed the offer of one of these requests. It
-- proves the delivery, whatever state the request was in.

-- name: ConnectIntroSend :exec
UPDATE intro_sends
SET state = 'connected', contact = ?, ticket = NULL, description = NULL,
    sealed = NULL, trouble = NULL
WHERE invitation = ?;

-- Whether a sweep has anything to do, so that most sweeps write nothing.

-- name: IntroSendSweepDue :many
SELECT seq FROM intro_sends
WHERE (state IN ('preparing', 'sealed', 'sending')
       AND deadline <= sqlc.arg(now))
   OR (state NOT IN ('preparing', 'sealed', 'sending')
       AND deadline <= sqlc.arg(now) AND created_at < sqlc.arg(forget_before))
LIMIT 1;

-- A request that never began an append cannot have been delivered.

-- name: ExpireIntroSends :exec
UPDATE intro_sends
SET state = 'expired', ticket = NULL, description = NULL, sealed = NULL
WHERE state IN ('preparing', 'sealed') AND deadline <= sqlc.arg(now);

-- One that did may have been, so its end says so.

-- name: LoseIntroSends :exec
UPDATE intro_sends SET state = 'unconfirmed', sealed = NULL
WHERE state = 'sending' AND deadline <= sqlc.arg(now);

-- name: PruneIntroSends :exec
DELETE FROM intro_sends
WHERE state NOT IN ('preparing', 'sealed', 'sending')
  AND deadline <= sqlc.arg(now) AND created_at < sqlc.arg(forget_before);
