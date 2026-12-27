-- Since 0.22.0: a subject's passkeys, listed and removed.
CREATE INDEX passkey_subject ON passkey (subject)
