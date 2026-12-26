-- Intro queues (ADR-017): their key documents, their admission rows and the
-- mailbox's challenge secret. Every write here runs inside a transaction
-- mailbox/service or the sweep opened.

-- name: IntroKeys :one
SELECT current_key, previous_key FROM intro_keys WHERE queue_id = ?;

-- name: PutIntroKeys :exec
INSERT OR REPLACE INTO intro_keys (queue_id, current_key, previous_key)
VALUES (?, ?, ?);

-- name: IntroState :one
SELECT mailbox_secret, time_floor FROM intro_state WHERE id = 1;

-- name: InsertIntroState :exec
INSERT INTO intro_state (id, mailbox_secret, time_floor)
VALUES (1, ?, 0);

-- name: RaiseIntroFloor :exec
UPDATE intro_state SET time_floor = sqlc.arg(time_floor)
WHERE id = 1 AND time_floor < sqlc.arg(time_floor);

-- name: IntroAdmission :one
SELECT digest, deadline FROM intro_admissions
WHERE queue_id = sqlc.arg(queue_id) AND envelope_id = sqlc.arg(envelope_id)
  AND admitted_at > sqlc.arg(cutoff);

-- name: IntroAdmissionsAfter :one
SELECT COUNT(*) AS admitted FROM intro_admissions
WHERE queue_id = sqlc.arg(queue_id) AND admitted_at > sqlc.arg(cutoff);

-- name: PendingIntroRequests :one
SELECT COUNT(*) AS pending FROM envelopes
WHERE queue_id = sqlc.arg(queue_id) AND deadline >= sqlc.arg(now);

-- name: InsertIntroAdmission :exec
INSERT INTO intro_admissions (queue_id, envelope_id, digest, deadline,
                              admitted_at)
VALUES (?, ?, ?, ?, ?);

-- name: NewestStaleIntroAdmission :one
SELECT admitted_at FROM intro_admissions
WHERE admitted_at <= sqlc.arg(cutoff)
ORDER BY admitted_at DESC LIMIT 1;

-- name: DeleteStaleIntroAdmissions :exec
DELETE FROM intro_admissions WHERE admitted_at <= sqlc.arg(cutoff);
