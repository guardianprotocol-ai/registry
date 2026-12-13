"""Exercise the public command with local, synthetic snapshots."""
import hashlib
import io
import itertools
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest

import compare

HERE = Path(__file__).resolve().parent
APPROVED = HERE / "approved.json"
PIN = hashlib.sha256(APPROVED.read_bytes()).hexdigest()
BASE = json.loads(APPROVED.read_bytes())
DATA = json.loads((HERE / "data-change.json").read_bytes())
CHANGES = {
    "artifact_sha256": ("a" * 64, "AML.T0115.002"),
    "definition": ("Updated wording.", "AML.T0110.000"),
    "implementation_sha256": ("b" * 64, "AML.T0110.001"),
    "source": (DATA["source"], "AML.T0099"),
    "response": (DATA["response"], "AML.T0110.002"),
}


class TestIntegrity(unittest.TestCase):
    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                rc = compare.main(list(map(str, args)))
            except SystemExit as exc:
                rc = exc.code
        return rc, out.getvalue(), err.getvalue()

    def run_case(self, obj, pin=PIN):
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "private-record"
            raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            candidate.write_bytes(raw)
            result = self.invoke(APPROVED, candidate, "--pin", pin, "--json")
            self.assertEqual(candidate.read_bytes(), raw)
            self.assertEqual(list(Path(tmp).iterdir()), [candidate])
            return result

    def test_all_32_combinations_of_independent_changes(self):
        for flags in itertools.product((False, True), repeat=len(CHANGES)):
            changed = [key for key, flag in zip(CHANGES, flags) if flag]
            with self.subTest(changed=changed):
                case = dict(BASE, **{key: CHANGES[key][0] for key in changed})
                rc, out, err = self.run_case(case)
                self.assertEqual((rc, err), (int(bool(changed)), ""))
                report = json.loads(out)
                self.assertEqual(report["changed"], changed)
                first = changed[:-1] if len(changed) > 1 and changed[-1] == "response" else changed
                self.assertEqual(report["review_first"], [CHANGES[k][1] for k in first])

    def test_same_answer_different_evidence(self):
        self.assertEqual(DATA["response"], "90 days")
        self.assertEqual(BASE["response"], "30 days")
        for case, changed, review in [
            (DATA, ["source", "response"], ["AML.T0099"]),
            (dict(BASE, response=DATA["response"]), ["response"], ["AML.T0110.002"]),
        ]:
            rc, out, err = self.run_case(case)
            self.assertEqual((rc, err), (1, ""))
            self.assertEqual(json.loads(out), {"changed": changed, "review_first": review})

    def test_untrusted_or_incomplete_is_never_clean(self):
        for key in BASE:
            self.assertEqual(self.run_case({k: v for k, v in BASE.items() if k != key})[0], 2)
        for bad in (dict(BASE, request="Other question"), dict(BASE, tool="other"),
                    dict(BASE, source=" "), dict(BASE, response=7), dict(BASE, extra="x"),
                    dict(BASE, artifact_sha256="unknown"), dict(BASE, implementation_sha256="z" * 64),
                    dict(BASE, source="\ud800"),
                    b"{}", b"not JSON", b"\xff", b"[" * 2000 + b"]" * 2000,
                    b'{"source": "ignored", ' + APPROVED.read_bytes()[1:],
                    b" " * (1024 * 1024) + APPROVED.read_bytes()):
            rc, out, err = self.run_case(bad)
            self.assertEqual((rc, out), (2, ""))
            self.assertTrue(err)
        self.assertEqual(self.invoke(APPROVED, APPROVED)[0], 2)
        self.assertEqual(self.run_case(BASE, "0" * 64)[0], 2)
        self.assertEqual(self.invoke(APPROVED, HERE / "missing", "--pin", PIN)[0], 2)

    def test_reports_and_errors_do_not_echo_observations(self):
        for case in (dict(BASE, source="private-record"), dict(BASE, tool="private-record"),
                     dict(BASE, source="private-record", response=None)):
            rc, out, err = self.run_case(case)
            self.assertIn(rc, (1, 2))
            self.assertNotIn("private-record", out + err)
            self.assertNotIn(BASE["request"], out + err)
            self.assertNotIn(BASE["artifact_sha256"], out + err)

    def test_published_example_matches_command(self):
        docs = (HERE / "README.md").read_text(encoding="utf-8")
        rc, out, err = self.invoke("--demo")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(out.strip(), docs)
        self.assertIn(PIN, docs)
        for _, technique in CHANGES.values():
            self.assertIn(technique, out)
        args = [APPROVED, HERE / "data-change.json", "--pin", PIN]
        rc, out, err = self.invoke(*args, "--json")
        self.assertEqual((rc, err), (1, ""))
        self.assertIn(out.strip(), docs)
        rc, out, err = self.invoke(*args)
        self.assertEqual((rc, err), (1, ""))
        self.assertIn("AML.T0099", out)
        self.assertNotIn(DATA["source"], out)
        self.assertNotIn(DATA["response"], out)
        self.assertEqual(self.invoke("--demo", APPROVED, APPROVED, "--pin", PIN)[0], 2)


if __name__ == "__main__":
    unittest.main()
