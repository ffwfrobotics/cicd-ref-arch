#!/usr/bin/env python3
"""Import the test results of the commit a prebuilt image was built from (cicd.yaml spec.test.import).

  test_import.py <app dir> --server https://forge... --out ci-result

For apps whose own CI builds and tests (prebuilt mode, docs/enrollment.md): instead of running tests
again, the platform reads the results that CI published for the image's commit, and records them as
imported. The image names its commit with the OCI label org.opencontainers.image.revision; the results
are a generic package on this forge:

  spec:
    test:
      import: {package: <owner>/<name>, wait: 900}

  <owner>/generic/<name>/<full commit sha>/
    summary.json      {"commit", "branch", "run_url", "jobs": {"<job>": <exit code>, ...}}, uploaded last
    <job>.xml         JUnit XML, one per job (optional)

Writes <out>/junit/*.xml and <out>/imported.json, prints a log of what it found, and exits 1 if any job
failed or the results never appeared (waits up to `wait` seconds for summary.json), else 0.
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicd  # noqa: E402


def get(server: str, path: str, raw: bool = False):
    """GET with the bot's credentials: (status, body)."""
    auth = base64.b64encode(f"{os.environ.get('BOT', 'cicd-bot')}:{os.environ['FORGEJO_TOKEN']}".encode()).decode()
    req = urllib.request.Request(server.rstrip("/") + path, headers={"Authorization": f"Basic {auth}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
            return r.status, (data if raw else json.loads(data or b"null"))
    except urllib.error.HTTPError as e:
        return e.code, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("app")
    ap.add_argument("--server", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    spec = (yaml.safe_load(open(Path(a.app) / "cicd.yaml")) or {}).get("spec") or {}
    imp = (spec.get("test") or {}).get("import") or {}
    img = spec.get("image") or {}
    owner, _, name = str(imp.get("package") or "").partition("/")
    if not (owner and name and img.get("repository") and img.get("digest")):
        print("spec.test.import needs package: <owner>/<name>, and spec.image a repository and digest")
        return 1
    src = cicd.image_source(a.server, img["repository"], img["digest"])
    commit = src.get("commit")
    if not commit:
        print(f"{img['repository']}@{img['digest'][:19]} has no org.opencontainers.image.revision label: "
              "no commit to import results for")
        return 1
    base = f"/api/packages/{urllib.parse.quote(owner)}/generic/{urllib.parse.quote(name)}/{commit}"
    deadline = time.time() + int(imp.get("wait", 900))
    while True:
        code, summary = get(a.server, f"{base}/summary.json")
        if code == 200 and isinstance(summary, dict):
            break
        if time.time() >= deadline:
            print(f"no results for {commit[:12]} at {owner}/generic/{name} (HTTP {code}) after waiting")
            return 1
        time.sleep(20)
    out = Path(a.out)
    (out / "junit").mkdir(parents=True, exist_ok=True)
    code, files = get(a.server, f"/api/v1/packages/{urllib.parse.quote(owner)}/generic/{urllib.parse.quote(name)}/{commit}/files")
    names = [f["name"] for f in (files or []) if re.fullmatch(r"[A-Za-z0-9._-]+\.xml", f.get("name", ""))]
    for n in names:
        c, body = get(a.server, f"{base}/{n}", raw=True)
        if c == 200:
            (out / "junit" / n).write_bytes(body)
    jobs = {str(k): int(v) for k, v in (summary.get("jobs") or {}).items()}
    rec = {"package": f"{owner}/generic/{name}/{commit}", "repo": (imp.get("repo") or src.get("source")),
           "commit": commit, "branch": summary.get("branch"), "run_url": summary.get("run_url"),
           "jobs": jobs, "files": sorted(names)}
    (out / "imported.json").write_text(json.dumps(rec, indent=2) + "\n")
    print(f"imported results of {commit[:12]} ({summary.get('branch')}) from {rec['package']}")
    print(f"run: {summary.get('run_url')}")
    for j, rc in sorted(jobs.items()):
        print(f"  {j}: {'ok' if rc == 0 else f'failed (exit {rc})'}")
    if not jobs:
        print("summary.json lists no jobs")
        return 1
    return 0 if all(rc == 0 for rc in jobs.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
