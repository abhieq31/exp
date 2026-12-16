"""The public text stays inside what the software actually does."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _text():
    chunks = []
    for path in ROOT.rglob("*"):
        if ".git" in path.parts or path.suffix not in {".py", ".md", ".toml", ".yml", ".html"}:
            continue
        chunks.append(path.read_text(encoding="utf-8"))
    return "\n".join(chunks)


class DocTests(unittest.TestCase):
    def test_no_regulatory_or_inflated_claims(self):
        text = _text()
        self.assertNotIn("Part 11 " + "compliant", text)
        self.assertNotIn("Annex 11 " + "compliant", text)
        self.assertNotIn("10" + "⁶", text)
        self.assertNotIn("~" + "80%", text)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("inspired by", readme)
        self.assertIn("THREAT_MODEL.md", readme)
        self.assertIn("python3 -m opengxp.demo", readme)
        self.assertIn("audit_key", (ROOT / "THREAT_MODEL.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
