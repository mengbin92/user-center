-- 021: OIDC session binding, grant records, integration scope and versioned outbox routing.
--
-- All new columns default safely so existing clients and tokens keep their
-- current behavior until session_bound is explicitly enabled per OIDC client.

ALTER TABLE oidc_clients
    ADD COLUMN session_bound BOOLEAN NOT NULL DEFAULT FALSE;

-- NULL lets unbound sessions coexist under the unique index in both MySQL and SQLite.
ALTER TABLE iam_sessions
    ADD COLUMN oidc_sid VARCHAR(64) NULL,
    ADD UNIQUE KEY uk_iam_sessions_oidc_sid (oidc_sid);

ALTER TABLE oidc_consent_requests
    ADD COLUMN session_bound BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN session_id VARCHAR(64) NOT NULL DEFAULT '',
    ADD KEY idx_oidc_consent_req_user_client (user_id, client_id);

ALTER TABLE oidc_authorization_codes
    ADD COLUMN session_id VARCHAR(64) NOT NULL DEFAULT '',
    ADD KEY idx_oidc_code_user_client (user_id, client_id);

CREATE TABLE IF NOT EXISTS oidc_grants (
    grant_ref VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    service_owner VARCHAR(64) NOT NULL,
    session_id VARCHAR(64) NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    user_id BIGINT NOT NULL,
    identity_version BIGINT UNSIGNED NOT NULL,
    scope VARCHAR(512) NOT NULL,
    created_at DATETIME(3) NOT NULL,
    expires_at DATETIME(3) NOT NULL,
    revoked_at DATETIME(3) NULL,
    PRIMARY KEY (grant_ref),
    KEY idx_oidc_grant_session (session_id, revoked_at),
    KEY idx_oidc_grant_user_client (user_id, client_id, revoked_at),
    KEY idx_oidc_grant_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

ALTER TABLE oidc_refresh_tokens
    ADD KEY idx_oidc_refresh_ref (family_id),
    ADD KEY idx_oidc_refresh_user_client (user_id, client_id, revoked_at);

ALTER TABLE integration_clients
    ADD COLUMN oidc_client_ids TEXT NULL;

ALTER TABLE event_outbox
    ADD COLUMN target_client_id VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN target_service_owner VARCHAR(64) NOT NULL DEFAULT '',
    ADD KEY idx_event_outbox_target (event_type, schema_version, target_client_id, created_at);
