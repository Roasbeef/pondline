-- The named party's state (ADR-017): the names this daemon publishes, with
-- their intro queues, capabilities and key pairs, and the requests strangers
-- sent to them. A request's ticket is read by one query alone, and only
-- while its row is approved, so nothing can reach a ticket's mailbox before
-- the approval is stored. The schema's CHECKs hold the erasure rule: a row
-- in a final state cannot keep its ticket or its description.

-- name: InsertIntroName :exec
INSERT INTO intro_names
  (queue, name, approval, state, mailbox, read_capability, admin_capability,
   current_pair, current_since, revision, settled, auto_since, auto_used)
VALUES (?, ?, ?, 'live', ?, ?, ?, ?, ?, 1, 0, 0, 0);

-- name: IntroNames :many
SELECT queue, name, approval, state, mailbox, read_capability,
       admin_capability, current_pair, current_since, previous_pair,
       previous_since, revision, settled, overlap_left, auto_since, auto_used
FROM intro_names ORDER BY rowid;

-- name: UpdateIntroName :exec
UPDATE intro_names
SET state = ?, current_pair = ?, current_since = ?, previous_pair = ?,
    previous_since = ?, revision = ?, settled = ?, overlap_left = ?,
    auto_since = ?, auto_used = ?
WHERE queue = ?;

-- name: DeleteIntroName :exec
DELETE FROM intro_names WHERE queue = ?;

-- name: InsertIntroRequest :exec
INSERT INTO intro_requests
  (locator, request, queue, name, state, deadline, keep_until, received_at,
   ticket, description, contact_description, budget)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- One request, found by the identifier this daemon gave it or by its
-- ticket's locator. A null argument matches nothing.

-- name: FindIntroRequest :many
SELECT request, name, state, deadline, keep_until, received_at, description,
       contact_description, budget, contact
FROM intro_requests
WHERE request = sqlc.narg(request) OR locator = sqlc.narg(locator);

-- The operator's list: the open requests before the finished ones, so a
-- finished one never pushes one still to be decided off the first page.

-- name: IntroRequests :many
SELECT request, name, state, deadline, keep_until, received_at, description,
       contact_description, budget, contact
FROM intro_requests
ORDER BY state NOT IN ('pending', 'approved'), seq
LIMIT ? OFFSET ?;

-- name: PendingIntroCount :one
SELECT CAST(COUNT(*) AS INTEGER) AS total FROM intro_requests
WHERE queue = ? AND state = 'pending';

-- name: ApproveIntroRequest :many
UPDATE intro_requests
SET state = 'approved', contact_description = ?, budget = ?
WHERE request = ? AND state = 'pending'
RETURNING request;

-- Ends a request and erases its ticket and description in one statement. No
-- returned row means the request was not open, and the caller's transaction
-- must not commit.

-- name: EndIntroRequest :many
UPDATE intro_requests
SET state = ?, contact = ?, ticket = NULL, description = NULL
WHERE request = ? AND state IN ('pending', 'approved')
RETURNING request;

-- name: DeclinePendingIntroRequests :exec
UPDATE intro_requests
SET state = 'declined', ticket = NULL, description = NULL
WHERE queue = ? AND state = 'pending';

-- name: KeepIntroRequest :exec
UPDATE intro_requests SET keep_until = ? WHERE locator = ?;

-- name: ApprovedIntroRequests :many
SELECT request FROM intro_requests WHERE state = 'approved' ORDER BY seq;

-- name: ApprovedIntroTicket :one
SELECT ticket FROM intro_requests WHERE request = ? AND state = 'approved';

-- Whether a sweep has anything to do, so that most sweeps write nothing.

-- name: IntroSweepDue :many
SELECT seq FROM intro_requests
WHERE (state = 'pending' AND deadline < sqlc.arg(now))
   OR (state NOT IN ('pending', 'approved') AND keep_until < sqlc.arg(now))
LIMIT 1;

-- The machine's Tick (core/intro_request) on every request at once: a
-- pending one past its deadline expires, and no other state changes. One
-- statement, because a stranger can give every request one deadline.

-- name: ExpireIntroRequests :exec
UPDATE intro_requests
SET state = 'expired', ticket = NULL, description = NULL
WHERE state = 'pending' AND deadline < sqlc.arg(now);

-- The latest time any request about to be deleted could still be replayed
-- under. No row when there is none to delete.

-- name: LatestFinishedIntroRequest :many
SELECT keep_until FROM intro_requests
WHERE state NOT IN ('pending', 'approved') AND keep_until < sqlc.arg(now)
ORDER BY keep_until DESC LIMIT 1;

-- name: PruneIntroRequests :exec
DELETE FROM intro_requests
WHERE state NOT IN ('pending', 'approved') AND keep_until < sqlc.arg(now);

-- name: IntroFloor :one
SELECT floor FROM intro_floor WHERE id = 1;

-- name: SetIntroFloor :exec
UPDATE intro_floor SET floor = ? WHERE id = 1;

-- The names a contact may not be given again: what each open relationship
-- is called, and what the contact of each approved request, and of each
-- request of ours that may still be answered, will be.

-- name: ContactNamesInUse :many
SELECT description FROM relationships WHERE phase <> 'closed'
UNION ALL
SELECT COALESCE(contact_description, '') FROM intro_requests
WHERE state = 'approved'
UNION ALL
SELECT intro_sends.contact_name AS description
FROM intro_sends JOIN offers ON offers.invitation = intro_sends.invitation
WHERE offers.phase IN ('provisioning', 'open');
