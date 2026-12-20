ALTER TABLE organizations ADD COLUMN event_revision BIGINT UNSIGNED NOT NULL DEFAULT 0;
UPDATE organizations o JOIN (
    SELECT aggregate_id, MAX(aggregate_revision) AS previous_revision
    FROM event_outbox WHERE aggregate_type = 'organization' GROUP BY aggregate_id
) e ON e.aggregate_id = o.id
SET o.event_revision = e.previous_revision WHERE o.event_revision < e.previous_revision;
