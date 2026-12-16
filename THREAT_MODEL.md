# Threat model

OpenGxP keeps an audit trail inside the same SQLite file as the records. Verification can show that the trail was not edited in place. It cannot, by itself, prove that the person who runs the process is honest.

This is not a statement of compliance with 21 CFR Part 11, EU GMP Annex 11, or any other regulation. The workflows are only inspired by those record-keeping practices.

## What is protected

- The sequence of audit events: who, what, when, which record, and the reason.
- Version snapshots and electronic signatures, which are insert-only.
- A parallel anchor, one hash per audit row, also insert-only.
- Passwords, stored as salted PBKDF2-SHA256. The audit key, if you set one, is not stored in the database.

## What an attacker can already do

Anyone who can run Python inside this process, or who can change the code, is a full administrator. Modules call the kernel in-process. A few arguments (`_system`, `_authenticated`) exist so those modules can record an automatic deviation or avoid hashing a password twice. They are not a network boundary.

The reference API listens on `127.0.0.1` and sends the password in a header on every request. There is no TLS, session, or SSO in this repository.

## What verification detects

`verify_audit_chain()` recomputes each row from the previous hash and checks three more things: sequence numbers start at 1 and do not skip, each row's `prev_hash` matches the row before it, and the anchor table has the same hashes and no extras.

SQLite triggers reject `UPDATE` and `DELETE` on the audit trail, the anchor, signatures, version snapshots, and the one-time seal flag. A new audit row whose `prev_hash` is not the current tip is rejected. An anchor row that does not match its audit row is rejected.

So the following fail verification, even after those triggers are dropped:

- Changing any hashed field (actor, time, action, record, detail, reason, either hash) and leaving the rest of the chain alone.
- Deleting a middle row, the last row, or every row, while the anchor remains.
- Deleting anchor rows while the audit rows remain.
- Inserting a signature, deleting one, or editing its meaning, displayed name, or time, unless the `esign` event changes in the same way.
- Editing a version snapshot after it was signed.

`verify_signatures()` returns false if the chain itself does not verify. It also returns false when a signature row and an `esign` event do not pair one to one. The kernel refuses to append another audit row when the chain does not verify under the key this process was given, so opening a keyed file without that key cannot leave a plain SHA-256 row behind.

Opening a database that already has rows and no anchor copies the current hashes into the anchor once and sets a flag. Later opens do not fill the anchor back in. Deleting the flag means deleting a trigger-protected row; doing that and restarting the process seals whatever trail is left. Treat that as replacing the file.

## What verification does not detect

- **A full rewrite.** Someone who can drop the triggers and rewrite every audit hash and every anchor hash can produce a new trail that verifies. Pass `audit_key` (or set `OPENGXP_AUDIT_KEY`) and the digest is an HMAC. The same rewrite then fails unless the attacker also has that key. The key lives in the process, not in the file. Losing the key means you can no longer verify that file.
- **A forged append by someone who can write SQL and, in keyed mode, has the key.** Extending the chain with a correctly linked row is an ordinary insert. The kernel's own writes do this.
- **Replacing the file** with an older, internally consistent copy. Nothing outside the file remembers the tip.
- **A lying clock.** Order is the sequence number. Timestamps are whatever the process clock said.
- **Stolen or shared passwords.** Lockout fires after three bad passwords for a known account. Unknown account names are hashed against a dummy salt so the slow step still runs, and the stored name is truncated, but each failure is still an audit row.
- **A database that is huge.** Verification reads the whole trail.

## Electronic signatures

A signature stores the signer's name, a meaning, a time, and the SHA-256 of the record id, version, state, and data. The same name and time are stored in the `esign` audit event, so changing them on the signature row alone fails verification. The password is checked again at signing time. The check is against the account database in this file. It is not a qualified signature, and it is not proof of legal identity.
