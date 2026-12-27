-- SPDX-FileCopyrightText: 2026 UltimateOTP contributors
-- SPDX-License-Identifier: GPL-3.0-or-later
--
-- Contract 2.1.0.
-- 1. An emailed code is only good for what it was asked for (`login`, `signup` or `reauth`).
-- 2. A rotation carries the list of devices that got the new key, signed by the rotating device.

CREATE TABLE email_codes_by_purpose (
    email TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'signup', 'reauth')),
    salt TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (email, purpose)
);

INSERT INTO email_codes_by_purpose (email, purpose, salt, code_hash, created_at, expires_at, attempts)
SELECT email, 'login', salt, code_hash, created_at, expires_at, attempts FROM email_codes;

DROP TABLE email_codes;

ALTER TABLE email_codes_by_purpose RENAME TO email_codes;

-- Device ids in ascending order, joined with commas; the epoch is accounts.key_epoch.
ALTER TABLE accounts ADD COLUMN roster_devices TEXT;
ALTER TABLE accounts ADD COLUMN roster_signed_by TEXT;
ALTER TABLE accounts ADD COLUMN roster_signature TEXT;
