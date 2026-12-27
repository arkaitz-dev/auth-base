-- Since 0.22.0 (SPEC §19): passkeys. Keyed by the SHA-256 of the credential id, which can
-- be 1364 characters long: more than some engines let an index hold.
CREATE TABLE passkey (credential_key VARCHAR(43) NOT NULL PRIMARY KEY, credential_id VARCHAR(1364) NOT NULL, subject VARCHAR(36) NOT NULL, public_key VARCHAR(1024) NOT NULL, algorithm INTEGER NOT NULL, sign_count BIGINT NOT NULL, backup_eligible SMALLINT NOT NULL, backed_up SMALLINT NOT NULL, created_at BIGINT NOT NULL)
