"""Rules around atomic writes, review, lockout, and the admin CLI."""
import os
import subprocess
import sys
import tempfile
import unittest

from opengxp import GxPError, core, open_system
from opengxp import modules as m

core.PBKDF2_ROUNDS = 1_000
PW = "Correct-Horse-9"


def setup_system():
    system = open_system()
    for name, roles in (
        ("ana", ["analyst"]),
        ("rev", ["lab_reviewer"]),
        ("qa", ["qa"]),
        ("auth", ["author"]),
        ("op", ["operator"]),
        ("sup", ["production_supervisor"]),
    ):
        system.create_user(name, name.upper(), roles, PW)
    return system, {name: system.user(name) for name in ("ana", "rev", "qa", "auth", "op", "sup")}


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.s, self.u = setup_system()

    def tearDown(self):
        self.s.close()

    def test_duplicate_user_and_short_password(self):
        with self.assertRaisesRegex(GxPError, "already exists"):
            self.s.create_user("ana", "Analyst", ["analyst"], PW)
        with self.assertRaisesRegex(GxPError, "at least 8"):
            self.s.create_user("new", "New", ["qa"], "short")

    def test_nan_is_rejected(self):
        with self.assertRaises(GxPError):
            self.s.create(self.u["auth"], "dms.document", {
                "title": "T", "doc_code": "SOP-1", "content": float("nan")})

    def test_failed_logins_reset_and_unlock(self):
        for _ in range(2):
            with self.assertRaises(GxPError):
                self.s.authenticate("ana", "wrong-password")
        self.s.authenticate("ana", PW)
        for _ in range(2):
            with self.assertRaises(GxPError):
                self.s.authenticate("ana", "wrong-password")
        self.s.authenticate("ana", PW)
        for _ in range(3):
            with self.assertRaises(GxPError):
                self.s.authenticate("ana", "wrong-password")
        with self.assertRaisesRegex(GxPError, "locked"):
            self.s.authenticate("ana", PW)
        self.s.unlock_user("ana", actor="qa")
        self.assertEqual(self.s.authenticate("ana", PW)["username"], "ana")
        with self.assertRaisesRegex(GxPError, "invalid"):
            self.s.authenticate("nobody", "wrong-password")
        self.s.authenticate("ana", PW)

    def test_stale_write_is_rejected(self):
        doc = self.s.create(self.u["auth"], "dms.document", {
            "title": "T", "doc_code": "SOP-1", "content": "v1"})
        stale = self.s.get(doc["id"])
        self.s.update(self.u["auth"], doc["id"], {"content": "v2"}, "typo")
        with self.assertRaisesRegex(GxPError, "concurrently"):
            self.s._write(self.u["auth"], stale, stale["state"], stale["data"], "record.update", {}, "stale")
        self.assertEqual(self.s.get(doc["id"])["data"]["content"], "v2")
        self.assertEqual(self.s.verify_audit_chain(), (True, None))

    def _sample_in_testing(self):
        spec = self.s.create(self.u["auth"], "lims.spec", {
            "product": "Tablet",
            "tests": [{"test": "assay", "min": 95, "max": 105, "unit": "%"}]})
        self.s.transition(self.u["qa"], spec["id"], "approve", PW)
        sample = m.register_sample(self.s, self.u["ana"], spec["id"], "LOT-9")
        self.s.transition(self.u["ana"], sample["id"], "receive")
        self.s.transition(self.u["ana"], sample["id"], "start_testing")
        return sample

    def test_non_numeric_result_is_rejected(self):
        sample = self._sample_in_testing()
        with self.assertRaisesRegex(GxPError, "number"):
            m.enter_result(self.s, self.u["ana"], sample["id"], "assay", "high")
        with self.assertRaisesRegex(GxPError, "number"):
            m.enter_result(self.s, self.u["ana"], sample["id"], "assay", True)
        self.assertEqual(self.s.get(sample["id"])["data"]["results"], {})

    def test_oos_rolls_back_when_the_deviation_cannot_be_opened(self):
        sample = self._sample_in_testing()
        original = m.raise_deviation

        def boom(*_args, **_kwargs):
            raise GxPError("boom")

        m.raise_deviation = boom
        try:
            with self.assertRaisesRegex(GxPError, "boom"):
                m.enter_result(self.s, self.u["ana"], sample["id"], "assay", 10)
        finally:
            m.raise_deviation = original
        self.assertEqual(self.s.get(sample["id"])["data"]["results"], {})
        self.assertEqual(self.s.find("qms.deviation"), [])
        self.assertEqual(self.s.verify_audit_chain(), (True, None))

    def test_analyst_cannot_review_their_own_results(self):
        self.s.create_user("both", "Both Roles", ["analyst", "lab_reviewer"], PW)
        both = self.s.user("both")
        sample = self._sample_in_testing()
        m.enter_result(self.s, both, sample["id"], "assay", 100)
        self.s.transition(both, sample["id"], "complete_testing")
        with self.assertRaisesRegex(GxPError, "second-person"):
            self.s.transition(both, sample["id"], "review", PW)
        self.assertEqual(
            self.s.transition(self.u["rev"], sample["id"], "review", PW)["state"], "reviewed")

    def test_operator_cannot_review_their_own_batch(self):
        self.s.create_user("both", "Both Roles", ["operator", "production_supervisor"], PW)
        both = self.s.user("both")
        mbr = self.s.create(self.u["auth"], "mes.mbr", {
            "product": "Tablet",
            "steps": [{"id": "10", "instruction": "Dispense"}]})
        self.s.transition(self.u["qa"], mbr["id"], "approve", PW)
        batch = m.create_batch(self.s, self.u["sup"], mbr["id"], "B9")
        self.s.transition(both, batch["id"], "start")
        m.record_step(self.s, both, batch["id"], "10", None, PW)
        self.s.transition(both, batch["id"], "complete")
        with self.assertRaisesRegex(GxPError, "did not execute"):
            self.s.transition(both, batch["id"], "production_review", PW)

    def test_closed_deviation_rejects_a_new_capa(self):
        dev = self.s.create(self.u["qa"], "qms.deviation", {"title": "Leak", "description": "seen"})
        self.s.transition(self.u["qa"], dev["id"], "start_investigation")
        self.s.update(self.u["qa"], dev["id"], {
            "root_cause": "seal", "impact_assessment": "none"}, "investigation")
        self.s.transition(self.u["qa"], dev["id"], "submit")
        self.s.transition(self.u["qa"], dev["id"], "approve_closure", PW)
        with self.assertRaisesRegex(GxPError, "closed"):
            m.open_capa(self.s, self.u["qa"], dev["id"], "Replace seal", "this week")

    def test_effective_document_stays_put_if_supersede_fails(self):
        doc = self.s.create(self.u["auth"], "dms.document", {
            "title": "T", "doc_code": "SOP-1", "content": "a"})
        self.s.transition(self.u["auth"], doc["id"], "submit_for_review")
        self.s.transition(self.u["qa"], doc["id"], "approve", PW)
        self.s.transition(self.u["qa"], doc["id"], "make_effective")
        rev = m.revise_document(self.s, self.u["auth"], doc["id"])
        self.s.transition(self.u["auth"], rev["id"], "submit_for_review")
        self.s.transition(self.u["qa"], rev["id"], "approve", PW)
        original = self.s.transition

        def wrapped(user, rid, name, *args, **kwargs):
            if name == "supersede":
                raise GxPError("boom")
            return original(user, rid, name, *args, **kwargs)

        self.s.transition = wrapped
        try:
            with self.assertRaisesRegex(GxPError, "boom"):
                self.s.transition(self.u["qa"], rev["id"], "make_effective")
        finally:
            self.s.transition = original
        self.assertEqual(self.s.get(rev["id"])["state"], "approved")
        self.assertEqual(self.s.get(doc["id"])["state"], "effective")
        self.assertEqual(self.s.verify_audit_chain(), (True, None))

    def test_admin_verify_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cli.db")
            proc = subprocess.run(
                [sys.executable, "-m", "opengxp.admin", path, "verify"],
                check=False, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("intact=true", proc.stdout)
            system = open_system(path)
            system.create_user("auth", "Author", ["author"], PW)
            system.db.execute("DROP TRIGGER IF EXISTS audit_trail_no_update")
            system.db.execute("UPDATE audit_trail SET username='mallory' WHERE seq=1")
            system.close()
            proc = subprocess.run(
                [sys.executable, "-m", "opengxp.admin", path, "verify"],
                check=False, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("intact=false", proc.stdout)
            unlock = subprocess.run(
                [sys.executable, "-m", "opengxp.admin", path, "unlock", "auth"],
                check=False, capture_output=True, text=True)
            self.assertEqual(unlock.returncode, 0, unlock.stderr)
            self.assertIn("unlocked auth", unlock.stdout)


if __name__ == "__main__":
    unittest.main()
