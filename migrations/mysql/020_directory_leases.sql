ALTER TABLE directory_sources
    ADD COLUMN lease_id VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN lease_until DATETIME(3) NULL;
