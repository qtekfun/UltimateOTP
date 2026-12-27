-- SPDX-FileCopyrightText: 2026 UltimateOTP contributors
-- SPDX-License-Identifier: GPL-3.0-or-later
--
-- Contract 2.0.0 (decisions 25 and 26). A device's key to receive the vault key is now an X-Wing
-- key, and the vault key under the password is gone from the server for good. Accounts made by a
-- 1.x app stay readable in the database, but a 2.0 app cannot use them: create the account again
-- from a phone that still has the entries.

ALTER TABLE devices RENAME COLUMN x25519_public_key TO kem_public_key;
ALTER TABLE pairings RENAME COLUMN x25519_public_key TO kem_public_key;
ALTER TABLE accounts DROP COLUMN password_wrap;
