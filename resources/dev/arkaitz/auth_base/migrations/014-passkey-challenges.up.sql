-- Since 0.22.0: what a passkey signs, apart from the links so that neither can stand for
-- the other. A registration's is bound to a subject and its generation; a sign-in's to nobody.
CREATE TABLE passkey_challenge (challenge VARCHAR(43) NOT NULL PRIMARY KEY, subject VARCHAR(36), generation BIGINT, expires_at BIGINT NOT NULL)
