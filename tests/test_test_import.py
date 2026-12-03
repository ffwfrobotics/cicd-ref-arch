"""Imported test results (cicd.yaml spec.test.import, tools/test_import.py) and their ci-result record.
Run: python3 -m unittest discover -s tests"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import test_import  # noqa: E402

COMMIT = "c" * 40
JUNIT = ('<testsuites><testsuite name="s"><testcase classname="a" name="ok"/>'
         '<testcase classname="a" name="bad"><failure message="boom"/></testcase>'
         '<testcase classname="a" name="skip"><skipped/></testcase></testsuite></testsuites>')


class Import(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "app").mkdir()
        (self.tmp / "app/cicd.yaml").write_text(json.dumps({"spec": {
            "image": {"repository": "forge.example/ffwf-iac/x-web", "tag": "master", "digest": "sha256:" + "1" * 64},
            "test": {"import": {"package": "ffwf-iac/x-ci", "wait": 0}}}}))
        self.files = {"summary.json": {"commit": COMMIT, "branch": "master", "run_url": "https://f/run/1",
                                       "jobs": {"web": 0, "lint": 0}},
                      "web.xml": JUNIT.encode(), "lint.xml": b"<testsuite><testcase classname='l' name='x'/></testsuite>"}
        self.real = test_import.get, test_import.cicd.image_source
        test_import.get = self.get
        test_import.cicd.image_source = lambda server, repo, digest: {"commit": COMMIT, "source": None}
        os.environ["FORGEJO_TOKEN"] = "t"

    def tearDown(self):
        test_import.get, test_import.cicd.image_source = self.real
        del os.environ["FORGEJO_TOKEN"]

    def get(self, server, path, raw=False):
        if path.endswith(f"/x-ci/{COMMIT}/files"):
            return 200, [{"name": n} for n in self.files]
        name = path.rsplit("/", 1)[1]
        if f"/api/packages/ffwf-iac/generic/x-ci/{COMMIT}/" in path and name in self.files:
            return 200, self.files[name]
        return 404, None

    def run_import(self):
        sys.argv = ["test_import.py", str(self.tmp / "app"), "--server", "https://forge.example", "--out", str(self.tmp / "out")]
        return test_import.main()

    def test_passing_jobs_and_the_record(self):
        self.assertEqual(self.run_import(), 0)
        imp = json.loads((self.tmp / "out/imported.json").read_text())
        self.assertEqual((imp["commit"], imp["run_url"], imp["files"]), (COMMIT, "https://f/run/1", ["lint.xml", "web.xml"]))
        (self.tmp / "out/test.log").write_text("imported\n")
        rec = json.loads(subprocess.run([sys.executable, str(REPO / "tools/ci_result.py"), "test", "--log", str(self.tmp / "out/test.log"),
                                         "--rc", "0", "--started", "2026-12-03T00:00:00Z", "--duration", "1",
                                         "--junit", str(self.tmp / "out/junit"), "--imported", str(self.tmp / "out/imported.json")],
                                        capture_output=True, text=True, check=True).stdout)
        self.assertEqual(rec["summary"], {"total": 4, "passed": 2, "failed": 1, "skipped": 1})
        self.assertEqual(rec["imported"]["commit"], COMMIT)
        self.assertEqual(rec["failures"][0]["test"], "a.bad")

    def test_a_failed_job_fails(self):
        self.files["summary.json"]["jobs"]["web"] = 1
        self.assertEqual(self.run_import(), 1)

    def test_no_results_fails_after_the_wait(self):
        del self.files["summary.json"]
        self.assertEqual(self.run_import(), 1)

    def test_no_revision_label_fails(self):
        test_import.cicd.image_source = lambda *a: {"commit": None, "source": None}
        self.assertEqual(self.run_import(), 1)
