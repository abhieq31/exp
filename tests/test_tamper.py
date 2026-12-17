"""Tamper cases for the hash chain, the anchor, and signatures."""
import os
import sqlite3
import tempfile
import threading
import unittest

from opengxp import GxPError, core, open_system
from opengxp.core import GENESIS

core.PBKDF2_ROUNDS = 1_000
PW = "Correct-Horse-9"
KEY = b"opengxp-test-key!"


def fresh(key=None):
    system = open_system(audit_key=key)
    system.create_user("auth", "Author", ["author"], PW)
    return system, system.user("auth")


def drop(system, table, ops=("update", "delete")):
    for op in ops:
        system.db.execute(f"DROP TRIGGER IF EXISTS {table}_no_{op}")


class TamperTests(unittest.TestCase):
    def test_each_hashed_field_breaks_the_chain(self):
        fields = {
            "username": "mallory",
            "ts": "2000-01-01T00:00:00.000000+00:00",
            "action": "rewritten",
            "record_id": "not-a-real-id",
            "detail": '{"tampered":true}',
            "reason": "forged",
            "prev_hash": "f" * 64,
            "hash": "ab" * 32,
        }
        for name, value in fields.items():
            with self.subTest(field=name):
                system, _user = fresh()
                self.addCleanup(system.close)
                drop(system, "audit_trail", ("update",))
                system.db.execute(f"UPDATE audit_trail SET {name}=? WHERE seq=1", (value,))
                self.assertEqual(system.verify_audit_chain(), (False, 1))

    def test_deleting_rows_leaves_the_anchor(self):
        system, user = fresh()
        self.addCleanup(system.close)
        system.create_user("qa", "QA", ["qa"], PW)
        system.create(user, "dms.document", {"title": "T", "doc_code": "SOP-1", "content": "v"})
        last = system.db.execute("SELECT MAX(seq) AS n FROM audit_trail").fetchone()["n"]
        drop(system, "audit_trail", ("delete",))
        system.db.execute("DELETE FROM audit_trail WHERE seq=2")
        self.assertEqual(system.verify_audit_chain(), (False, 3))
        system.db.execute("DELETE FROM audit_trail WHERE seq=?", (last,))
        self.assertFalse(system.verify_audit_chain()[0])
        system.db.execute("DELETE FROM audit_trail")
        self.assertFalse(system.verify_audit_chain()[0])

    def test_removed_anchors_are_not_resealed_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.db")
            system = open_system(path)
            system.create_user("auth", "Author", ["author"], PW)
            system.close()
            system = open_system(path)
            drop(system, "audit_anchor", ("delete",))
            system.db.execute("DELETE FROM audit_anchor")
            self.assertFalse(system.verify_audit_chain()[0])
            system.close()
            reopened = open_system(path)
            self.addCleanup(reopened.close)
            self.assertFalse(reopened.verify_audit_chain()[0])

    def test_insert_must_extend_the_tip(self):
        system, _user = fresh()
        self.addCleanup(system.close)
        with self.assertRaises(sqlite3.IntegrityError):
            system.db.execute(
                "INSERT INTO audit_trail(ts, username, action, record_id, detail, reason, prev_hash, hash)"
                " VALUES (?,?,?,?,?,?,?,?)",
                ("t", "x", "y", None, "{}", None, "nope", "ab" * 32),
            )
        self.assertEqual(system.verify_audit_chain()[0], True)

    def test_fake_signature_and_edited_meaning_fail_verification(self):
        system, user = fresh()
        self.addCleanup(system.close)
        doc = system.create(user, "dms.document", {"title": "T", "doc_code": "SOP-1", "content": "v"})
        system.db.execute(
            "INSERT INTO signatures(record_id, version, username, full_name, meaning, signed_at, content_hash)"
            " VALUES (?,?,?,?,?,?,?)",
            (doc["id"], 1, "auth", "Author", "Forged", "2020-01-01T00:00:00+00:00", "ab" * 32),
        )
        self.assertEqual(system.verify_audit_chain(), (True, None))
        self.assertFalse(system.verify_signatures(doc["id"]))
        drop(system, "signatures", ("delete",))
        system.db.execute("DELETE FROM signatures")
        system.sign(user, doc, "Reviewed draft", PW)
        self.assertTrue(system.verify_signatures(doc["id"]))
        drop(system, "signatures", ("update",))
        system.db.execute("UPDATE signatures SET meaning='Forged approval'")
        self.assertFalse(system.verify_signatures(doc["id"]))
        self.assertTrue(system.verify_audit_chain()[0])
        system.db.execute("UPDATE signatures SET full_name='Someone Else', meaning='Reviewed draft'")
        self.assertFalse(system.verify_signatures(doc["id"]))
        system.db.execute("UPDATE signatures SET full_name='Author', signed_at='2000-01-01T00:00:00+00:00'")
        self.assertFalse(system.verify_signatures(doc["id"]))
        system.db.execute("DELETE FROM signatures")
        self.assertFalse(system.verify_signatures(doc["id"]))

    def test_edited_snapshot_breaks_the_signature(self):
        system, user = fresh()
        self.addCleanup(system.close)
        doc = system.create(user, "dms.document", {"title": "T", "doc_code": "SOP-1", "content": "v"})
        system.sign(user, doc, "Reviewed draft", PW)
        drop(system, "record_versions", ("update",))
        system.db.execute(
            "UPDATE record_versions SET data=? WHERE version=1",
            ('{"content":"tampered","doc_code":"SOP-1","title":"T"}',),
        )
        self.assertFalse(system.verify_signatures(doc["id"]))
        self.assertTrue(system.verify_audit_chain()[0])

    def test_key_holder_can_rebuild_a_chain_and_the_key_is_not_in_the_file(self):
        """A full rewrite verifies only for a caller who already has the key."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "keyed.db")
            system = open_system(path, audit_key=KEY)
            system.create_user("auth", "Author", ["author"], PW)
            system.create_user("qa", "QA", ["qa"], PW)
            drop(system, "audit_trail", ("update",))
            drop(system, "audit_anchor", ("update",))
            rows = system.db.execute("SELECT * FROM audit_trail ORDER BY seq").fetchall()
            prev = GENESIS
            for row in rows:
                username = "mallory" if row["seq"] == 1 else row["username"]
                digest = system._chain_digest(
                    prev, row["ts"], username, row["action"], row["record_id"], row["detail"], row["reason"])
                system.db.execute(
                    "UPDATE audit_trail SET username=?, prev_hash=?, hash=? WHERE seq=?",
                    (username, prev, digest, row["seq"]),
                )
                system.db.execute("UPDATE audit_anchor SET hash=? WHERE seq=?", (digest, row["seq"]))
                prev = digest
            self.assertEqual(system.verify_audit_chain(), (True, None))
            system.close()
            with open(path, "rb") as handle:
                self.assertNotIn(KEY, handle.read())
            without = open_system(path)
            self.addCleanup(without.close)
            self.assertFalse(without.verify_audit_chain()[0])

    def test_missing_key_refuses_writes_and_leaves_the_chain_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "keyed.db")
            system = open_system(path, audit_key=KEY)
            system.create_user("auth", "Author", ["author"], PW)
            system.close()
            bare = open_system(path)
            self.assertFalse(bare.verify_audit_chain()[0])
            with self.assertRaisesRegex(GxPError, "refusing to append"):
                bare.create_user("qa", "QA", ["qa"], PW)
            bare.close()
            wrong = open_system(path, audit_key=b"another-test-key!")
            with self.assertRaisesRegex(GxPError, "refusing to append"):
                wrong.create_user("qa", "QA", ["qa"], PW)
            wrong.close()
            restored = open_system(path, audit_key=KEY)
            self.addCleanup(restored.close)
            self.assertEqual(restored.verify_audit_chain(), (True, None))
            restored.create_user("qa", "QA", ["qa"], PW)
            self.assertEqual(restored.verify_audit_chain(), (True, None))

    def test_parallel_creates_keep_one_chain(self):
        system, user = fresh()
        self.addCleanup(system.close)
        errors = []

        def worker(i):
            try:
                system.create(user, "dms.document", {
                    "title": f"T{i}", "doc_code": f"SOP-{i}", "content": "x"})
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(system.verify_audit_chain(), (True, None))
        self.assertEqual(len(system.find("dms.document")), 8)


if __name__ == "__main__":
    unittest.main()
