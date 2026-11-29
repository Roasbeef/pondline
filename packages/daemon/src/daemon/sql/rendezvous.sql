-- The one piece of rendezvous state a daemon keeps (ADR-016): a row per
-- guess a spoken-code run may have spent at the code's words, keyed by the
-- rendezvous endpoint's text, with the time it was reserved. A run reserves
-- its row before the guess can leave or be judged, and deletes it again
-- only when the other side proved it held the words, so a crash, a deadline
-- or a hostile mailbox leaves the row standing and counted. A daemon
-- refuses codes at an endpoint once enough rows fall inside the window.
-- Rows hold an endpoint and a time only, never a code, a word or a message.

-- name: RendezvousFailureCount :one
SELECT CAST(COUNT(*) AS INTEGER) AS total FROM rendezvous_failures
WHERE endpoint = sqlc.arg(endpoint) AND at > sqlc.arg(since);

-- name: PruneRendezvousFailures :exec
DELETE FROM rendezvous_failures WHERE at <= sqlc.arg(since);

-- name: ReserveRendezvousGuess :one
INSERT INTO rendezvous_failures (endpoint, at) VALUES (?, ?)
RETURNING seq;

-- name: ReleaseRendezvousGuess :exec
DELETE FROM rendezvous_failures WHERE seq = ?;
