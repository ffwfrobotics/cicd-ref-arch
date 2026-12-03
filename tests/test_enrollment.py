"""Enrollment modes: tenant records and bumping a source submodule (docs/enrollment.md).
Run: python3 -m unittest discover -s tests"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import cicd  # noqa: E402


def tenant(**spec):
    return {"metadata": {"name": "x"}, "spec": {"tenant": "t", "repo": "o/x", **spec}}


class Spec(unittest.TestCase):
    def test_old_records_are_direct(self):
        s = cicd.tenant_spec(tenant())
        self.assertEqual((s["kind"], s["mode"], s["path"], s["sources"]), ("App", "direct", ".", []))

    def test_wrapped_defaults(self):
        s = cicd.tenant_spec(tenant(mode="wrapped", sources=[{"path": "src", "repo": "o/src"}]))
        self.assertEqual(s["sources"][0], {"path": "src", "repo": "o/src", "branch": "main", "update": "follow"})

    def test_rejects(self):
        bad = [dict(mode="weird"), dict(kind="Thing"), dict(sources=[{"path": "src", "repo": "o/s"}]),
               dict(mode="wrapped", sources=[{"path": "../x", "repo": "o/s"}]),
               dict(mode="wrapped", sources=[{"path": "src", "repo": "o/s", "update": "sometimes"}]),
               dict(mode="wrapped", sources=[{"path": "src", "repo": "o/a"}, {"path": "src", "repo": "o/b"}]),
               dict(mode="wrapped", sources=[{"path": "src"}])]
        for spec in bad:
            with self.assertRaises(ValueError, msg=spec):
                cicd.tenant_spec(tenant(**spec))


def git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(cwd), *a],
                          capture_output=True, text=True, check=True).stdout.strip()


class Bump(unittest.TestCase):
    """bump against local repos: the forge's URL is a file:// directory, its API is a stub."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.server = f"file://{self.tmp}/forge"
        (self.tmp / "forge/ffwf-iac").mkdir(parents=True)
        # the IaC root (bare, as on the forge), with a src submodule at commit A of the source
        self.src = self.tmp / "src"
        self.src.mkdir()
        git(self.src, "init", "-q", "-b", "main")
        (self.src / "a").write_text("a")
        git(self.src, "add", "a")
        git(self.src, "commit", "-qm", "A")
        self.a = git(self.src, "rev-parse", "HEAD")
        (self.src / "b").write_text("b")
        git(self.src, "add", "b")
        git(self.src, "commit", "-qm", "B")
        self.b = git(self.src, "rev-parse", "HEAD")
        work = self.tmp / "iac-work"
        work.mkdir()
        git(work, "init", "-q", "-b", "main")
        (work / "cicd.yaml").write_text("kind: App\n")
        git(work, "add", "cicd.yaml")
        git(work, "update-index", "--add", "--cacheinfo", f"160000,{self.a},src")
        git(work, "commit", "-qm", "wrap")
        self.bare = self.tmp / "forge/ffwf-iac/x.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(work), str(self.bare)], check=True)
        # the platform repo's tenant record
        self.root = self.tmp / "root"
        (self.root / "tenants").mkdir(parents=True)
        (self.root / "tenants/_writable.yaml").write_text("owners: [ffwf-iac]\n")
        self.update = "follow"
        self.prs = []
        self.real_api = cicd.api
        cicd.api = self.api
        os.environ["FORGEJO_TOKEN"] = "t"
        os.environ["RUNNER_TEMP"] = str(self.tmp)

    def tearDown(self):
        cicd.api = self.real_api
        del os.environ["FORGEJO_TOKEN"], os.environ["RUNNER_TEMP"]

    def api(self, method, server, path, token, body=None):
        if path == "/repos/ffwf-iac/x":
            return 200, {"default_branch": "main"}
        if path.startswith("/repos/o/src/git/commits/"):
            sha = path.rsplit("/", 1)[1]
            return (200, {}) if sha in (self.a, self.b) else (404, "no")
        if method == "POST" and path == "/repos/ffwf-iac/x/pulls":
            self.prs.append(dict(body))
            return 201, {"number": len(self.prs)}
        if method == "GET" and path.startswith("/repos/ffwf-iac/x/pulls?"):
            return 200, [{"number": i + 1, "head": {"ref": p["head"]}, "base": {"ref": p["base"]}} for i, p in enumerate(self.prs)]
        if method == "PATCH" and path.startswith("/repos/ffwf-iac/x/pulls/"):
            self.prs[int(path.rsplit("/", 1)[1]) - 1].update(body)
            return 200, {}
        return 404, "unexpected"

    def record(self):
        (self.root / "tenants/x.yaml").write_text(yaml.safe_dump({"metadata": {"name": "x"}, "spec": {
            "tenant": "t", "mode": "wrapped", "repo": "ffwf-iac/x",
            "sources": [{"path": "src", "repo": "o/src", "branch": "main", "update": self.update}]}}))

    def run_bump(self, branch, sha):
        class A:
            app, source, actor, server = "x", "o/src", "ada", self.server
        A.branch, A.sha = branch, sha
        return cicd.bump(self.root, A)

    def gitlink(self, ref):
        return git(self.bare, "rev-parse", f"{ref}:src")

    def test_follow_moves_dev_with_trailers(self):
        self.record()
        self.run_bump("main", self.b)
        self.assertEqual(self.gitlink("main"), self.b)
        msg = git(self.bare, "log", "-1", "--format=%B", "main")
        self.assertIn(f"Source-Commit: {self.b}", msg)
        self.assertIn("Requested-by: ada", msg)
        self.assertIn("already at", self.run_bump("main", self.b))            # a redelivered push changes nothing

    def test_other_branch_gets_its_own_iac_branch_and_goes_on_delete(self):
        self.record()
        self.run_bump("feat/x", self.b)
        self.assertEqual(self.gitlink("src/feat-x"), self.b)
        self.assertEqual(self.gitlink("main"), self.a)                         # dev untouched
        self.run_bump("feat/x", cicd.ZERO)
        r = subprocess.run(["git", "-C", str(self.bare), "rev-parse", "--verify", "-q", "src/feat-x"], capture_output=True)
        self.assertNotEqual(r.returncode, 0)

    def test_pin_opens_a_pr_and_leaves_dev(self):
        self.update = "pin"
        self.record()
        self.run_bump("main", self.b)
        self.assertEqual(self.gitlink("main"), self.a)
        self.assertEqual(self.prs[0]["base"], "main")
        self.assertEqual(self.gitlink(self.prs[0]["head"]), self.b)

    def test_pin_coalesces_into_one_pr(self):
        self.update = "pin"
        self.record()
        (self.src / "c").write_text("c")
        git(self.src, "add", "c")
        git(self.src, "commit", "-qm", "C")
        c = git(self.src, "rev-parse", "HEAD")
        real = self.api
        self.api = lambda m, srv, path, tok, body=None: (200, {}) if path == f"/repos/o/src/git/commits/{c}" else real(m, srv, path, tok, body)
        cicd.api = self.api
        self.run_bump("main", self.b)
        self.run_bump("main", c)
        self.assertEqual(len(self.prs), 1)
        self.assertEqual(self.gitlink(self.prs[0]["head"]), c)
        self.assertIn(c[:7], self.prs[0]["title"])

    def test_a_developers_iac_root_is_never_written(self):
        (self.root / "tenants/x.yaml").write_text(yaml.safe_dump({"metadata": {"name": "x"}, "spec": {
            "tenant": "t", "mode": "monorepo", "repo": "dev/mono", "path": "apps/x",
            "sources": [{"path": "src", "repo": "o/src"}]}}))
        calls = []
        cicd.api = lambda *a, **k: calls.append(a) or (404, "unexpected")
        self.assertIn("not bumped", self.run_bump("main", self.b))
        self.assertEqual(calls, [])

    def test_unknown_commit_or_source_is_refused(self):
        self.record()
        with self.assertRaises(SystemExit):
            self.run_bump("main", "f" * 40)

        class A:
            app, source, branch, sha, actor, server = "x", "o/other", "main", self.b, "", self.server
        with self.assertRaises(SystemExit):
            cicd.bump(self.root, A)


if __name__ == "__main__":
    unittest.main()


class Detect(unittest.TestCase):
    def setUp(self):
        import wrap  # noqa: PLC0415
        self.wrap = wrap
        self.src = Path(tempfile.mkdtemp())

    def put(self, name, text="x"):
        p = self.src / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def kind(self):
        return self.wrap.detect(self.src)

    def test_own_dockerfile_wins(self):
        self.put("Dockerfile", "FROM x\nEXPOSE 9000\n")
        self.put("index.html")
        d = self.kind()
        self.assertEqual((d["kind"], d["dockerfile"], d["port"]), ("own", "src/Dockerfile", 9000))

    def test_static_site_in_public(self):
        self.put("public/index.html")
        d = self.kind()
        self.assertEqual((d["kind"], d["port"], d["run_as"]), ("static", 8080, 101))
        self.assertIn("COPY --chown=101:101 public/", d["text"])

    def test_python_and_node_and_nothing(self):
        self.put("requirements.txt")
        self.assertEqual(self.kind()["kind"], "none")          # no entry point to run
        self.put("app.py")
        self.assertIn('ENTRYPOINT ["python", "app.py"]', self.kind()["text"])
        other = Path(tempfile.mkdtemp())
        (other / "package.json").write_text('{"scripts": {"start": "node s.js"}}')
        self.assertEqual(self.wrap.detect(other)["kind"], "node")

    def test_generated_files(self):
        self.put("index.html")
        work = Path(tempfile.mkdtemp())
        made = self.wrap.generate(work, "demo", "o/demo-src", self.kind(), "follow")
        cfg = yaml.safe_load((work / "cicd.yaml").read_text())
        self.assertEqual(cfg["spec"]["build"], {"context": "src", "dockerfile": "Dockerfile"})
        dep = yaml.safe_load((work / "deploy/deployment.yaml").read_text())
        self.assertEqual(dep["spec"]["template"]["spec"]["securityContext"]["runAsUser"], 101)
        self.assertEqual(dep["spec"]["template"]["spec"]["containers"][0]["ports"][0]["containerPort"], 8080)
        self.assertIn("Dockerfile (static)", made)


class Monorepo(unittest.TestCase):
    def test_sources_from_gitmodules(self):
        import wrap  # noqa: PLC0415
        gm = ('[submodule "svc-a"]\n\tpath = svc-a\n\turl = ../fx-svc-a.git\n'
              '[submodule "config"]\n\tpath = config\n\turl = https://forge.example/ffwf-fixtures/fx-config.git\n'
              '[submodule "other"]\n\tpath = other\n\turl = ../fx-other.git\n')
        self.assertEqual(wrap.submodules(gm, "ffwf-fixtures/fx-mono"),
                         {"svc-a": "ffwf-fixtures/fx-svc-a", "config": "ffwf-fixtures/fx-config", "other": "ffwf-fixtures/fx-other"})
        inline = wrap.monorepo_sources("ffwf-fixtures/fx-mono", "apps/a", "../../svc-a", gm, "follow")
        self.assertEqual([x["path"] for x in inline], ["svc-a"])
        cfg = wrap.monorepo_sources("ffwf-fixtures/fx-mono", "config/apps/a", "../../../svc-a", gm, "pin")
        self.assertEqual([(x["path"], x["update"]) for x in cfg], [("config", "pin"), ("svc-a", "pin")])


class Drift(unittest.TestCase):
    def test_source_deploy_changes_warn(self):
        import intake  # noqa: PLC0415
        import wrap    # noqa: PLC0415
        work = Path(tempfile.mkdtemp())
        (work / "src/deploy").mkdir(parents=True)
        (work / "src/index.html").write_text("x")
        (work / "src/deploy/deployment.yaml").write_text("replicas: 5\n")
        wrap.generate(work, "w", "o/w", wrap.detect(work / "src"), "follow")
        got = []
        put = lambda cid, state, detail="", file=None, line=None: got.append((cid, state, detail))
        intake.drift_check(work, put)
        self.assertEqual(got[-1][:2], ("source-drift", "ok"))
        (work / "src/deploy/deployment.yaml").write_text("replicas: 9\n")
        (work / "src/cicd.yaml").write_text("kind: App\n")
        intake.drift_check(work, put)
        self.assertEqual(got[-1][1], "warn")
        self.assertIn("src/deploy/deployment.yaml", got[-1][2])
        self.assertIn("src/cicd.yaml", got[-1][2])

    def wrapped_own(self):
        """A source with its own Dockerfile and deploy/, wrapped: cicd.yaml builds src/Dockerfile."""
        import intake  # noqa: PLC0415
        import wrap    # noqa: PLC0415
        work = Path(tempfile.mkdtemp())
        (work / "src/deploy").mkdir(parents=True)
        (work / "src/Dockerfile").write_text("FROM x\nEXPOSE 9000\n")
        (work / "src/deploy/deployment.yaml").write_text("replicas: 5\n")
        wrap.generate(work, "w", "o/w", wrap.detect(work / "src"), "follow")
        spec = yaml.safe_load((work / "cicd.yaml").read_text())["spec"]
        self.assertEqual(spec["build"]["dockerfile"], "src/Dockerfile")
        got = []
        put = lambda cid, state, detail="", file=None, line=None: got.append((cid, state, detail))
        return intake, work, spec, got, put

    def test_built_source_dockerfile_is_not_watched(self):
        intake, work, spec, got, put = self.wrapped_own()
        (work / "src/Dockerfile").write_text("FROM y\nEXPOSE 9000\n")
        intake.drift_check(work, put, spec)
        self.assertEqual(got[-1][:2], ("source-drift", "ok"))
        intake.drift_check(work, put)          # without the spec, it's watched as before
        self.assertEqual(got[-1][1:], ("warn", "src/Dockerfile"))
        (work / "src/deploy/deployment.yaml").write_text("replicas: 9\n")
        intake.drift_check(work, put, spec)
        self.assertEqual(got[-1][1:], ("warn", "src/deploy/deployment.yaml"))

    def test_path_forms(self):
        intake, work, spec, got, put = self.wrapped_own()
        (work / "src/Dockerfile").unlink()     # gone counts as changed, too
        for df in ("./src/Dockerfile", "src//Dockerfile", "src/./Dockerfile"):
            intake.drift_check(work, put, {"build": {"context": "src", "dockerfile": df}})
            self.assertEqual(got[-1][:2], ("source-drift", "ok"), df)
        self.assertEqual(intake.built_source_file({"build": {"dockerfile": "src/sub/../Dockerfile"}}, "src"), "Dockerfile")
        self.assertEqual(intake.built_source_file({"build": {"dockerfile": "src/docker/app.Dockerfile"}}, "./src"),
                         "docker/app.Dockerfile")
        for df in ("Dockerfile", "srcx/Dockerfile", "src/../Dockerfile", "src", None):
            self.assertIsNone(intake.built_source_file({"build": {"dockerfile": df}}, "src"), df)

    def test_root_dockerfile_still_watches_the_source_one(self):
        intake, work, spec, got, put = self.wrapped_own()
        (work / "Dockerfile").write_text("FROM z\n")
        root = {"build": {"context": "src", "dockerfile": "Dockerfile"}}
        (work / "src/Dockerfile").write_text("FROM y\nEXPOSE 9000\n")
        intake.drift_check(work, put, root)
        self.assertEqual(got[-1][1:], ("warn", "src/Dockerfile"))


class Prebuilt(unittest.TestCase):
    def test_spec(self):
        s = cicd.tenant_spec(tenant(mode="prebuilt"))
        self.assertEqual(s["image"], {"update": "follow"})
        with self.assertRaises(ValueError):
            cicd.tenant_spec(tenant(mode="prebuilt", sources=[{"path": "src", "repo": "o/s"}]))

    def test_set_digest_keeps_the_rest(self):
        block = "# keep me\nspec:\n  image:\n    repository: r/x\n    tag: '1'\n    digest: sha256:aaa\n  service: {port: 80}\n"
        out = cicd.set_image_digest(block, "sha256:bbb")
        self.assertIn("# keep me", out)
        self.assertEqual(yaml.safe_load(out)["spec"]["image"]["digest"], "sha256:bbb")
        flow = "spec:\n  image: {repository: r/x, tag: '1', digest: sha256:aaa}\n"
        self.assertEqual(yaml.safe_load(cicd.set_image_digest(flow, "sha256:ccc"))["spec"]["image"]["digest"], "sha256:ccc")

    def test_generated_and_intake(self):
        import intake  # noqa: PLC0415
        import wrap    # noqa: PLC0415
        work = Path(tempfile.mkdtemp())
        wrap.generate_prebuilt(work, "pb", "reg/pb", "1.0", {"digest": "sha256:" + "d" * 64, "port": 8080, "run_as": 101}, "pin")
        cfg = yaml.safe_load((work / "cicd.yaml").read_text())
        self.assertNotIn("build", cfg["spec"])
        self.assertEqual(cfg["spec"]["image"]["tag"], "1.0")
        results, _ = intake.check(work, "pb", "main", False)
        by = {r["check"]: r["state"] for r in results} if results and "check" in results[0] else {r["id"]: r["state"] for r in results}
        self.assertEqual((by["dockerfile"], by["base-pinned"]), ("ok", "ok"))
        self.assertTrue(intake.runnable(results))


class PrebuiltBranches(unittest.TestCase):
    """image.branches: one image tag per source branch, deployed from the IaC branch src/<slug>."""
    CFG = ("# keep me\nkind: App\nmetadata: {name: x}\nspec:\n  image:\n    repository: forge.example/ffwf-iac/x-web\n"
           "    tag: master\n    digest: sha256:" + "0" * 64 + "\n  service: {name: x, port: 8080}\n")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        work = self.tmp / "iac-work"
        work.mkdir()
        git(work, "init", "-q", "-b", "main")
        (work / "cicd.yaml").write_text(self.CFG)
        git(work, "add", "cicd.yaml")
        git(work, "commit", "-qm", "prebuilt")
        self.bare = self.tmp / "forge/ffwf-iac/x.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(work), str(self.bare)], check=True)
        self.root = self.tmp / "root"
        (self.root / "tenants").mkdir(parents=True)
        (self.root / "tenants/_writable.yaml").write_text("owners: [ffwf-iac]\n")
        (self.root / "tenants/x.yaml").write_text(yaml.safe_dump({"metadata": {"name": "x"}, "spec": {
            "tenant": "t", "mode": "prebuilt", "repo": "ffwf-iac/x", "status": "approved",
            "image": {"update": "follow", "branches": {"repo": "john/src"}}}}))
        self.source_branches = ["master", "feat/Big_Thing"]
        self.tags = {"master": "sha256:" + "0" * 64, "feat-big-thing": "sha256:" + "1" * 64}
        self.deleted = []
        self.real = cicd.api, cicd.crane
        cicd.api, cicd.crane = self.api, self.crane
        os.environ["FORGEJO_TOKEN"] = "t"
        os.environ["RUNNER_TEMP"] = str(self.tmp)

    def tearDown(self):
        cicd.api, cicd.crane = self.real
        del os.environ["FORGEJO_TOKEN"], os.environ["RUNNER_TEMP"]

    def iac_branches(self):
        out = git(self.bare, "for-each-ref", "--format=%(refname:short)", "refs/heads")
        return out.split("\n") if out else []

    def api(self, method, server, path, token, body=None):
        import base64
        if path == "/repos/ffwf-iac/x":
            return 200, {"default_branch": "main"}
        if path.startswith("/repos/john/src/branches"):
            return 200, [{"name": b} for b in self.source_branches]
        if path.startswith("/repos/ffwf-iac/x/branches?"):
            return 200, [{"name": b} for b in self.iac_branches()]
        if method == "DELETE" and path.startswith("/repos/ffwf-iac/x/branches/"):
            import urllib.parse
            b = urllib.parse.unquote(path.rsplit("/", 1)[1])
            git(self.bare, "branch", "-D", b)
            self.deleted.append(b)
            return 204, None
        if method == "GET" and path.startswith("/repos/ffwf-iac/x/contents/cicd.yaml?ref="):
            ref = path.split("ref=", 1)[1]
            text = git(self.bare, "show", f"{ref}:cicd.yaml") + "\n"
            return 200, {"content": base64.b64encode(text.encode()).decode(), "sha": "s"}
        return 404, "unexpected"

    def crane(self, server, repository, *a):
        ref = a[-1]
        if a[0] == "digest":
            tag = ref.rsplit(":", 1)[1]
            d = self.tags.get(tag)
            return subprocess.CompletedProcess(a, 0 if d else 1, (d or "") + "\n", "" if d else "MANIFEST_UNKNOWN")
        if a[0] == "config":
            rev = ("c" * 40) if ref.endswith("1" * 64) else ("d" * 40)
            return subprocess.CompletedProcess(a, 0, '{"config": {"Labels": {"org.opencontainers.image.revision": "%s"}}}' % rev, "")
        raise AssertionError(a)

    def run_check(self):
        class A:
            server = str(self.tmp / "forge")
        return cicd.check_images(self.root, A)

    def test_tag_slug(self):
        self.assertEqual(cicd.tag_slug("feat/Big_Thing"), "feat-big-thing")
        self.assertEqual(cicd.tag_slug("--/--"), "x")
        self.assertEqual(len(cicd.tag_slug("a" * 70)), 63)
        self.assertEqual(cicd.tag_slug("123"), "123")
        self.assertFalse(cicd.tag_slug("a" * 62 + "/b").endswith("-"))

    def test_spec(self):
        s = cicd.tenant_spec(tenant(mode="prebuilt", image={"branches": {"repo": "john/src"}}))
        self.assertEqual(s["image"]["branches"], {"repo": "john/src", "tag": "{slug}"})
        for bad in ({"branches": {}}, {"branches": {"repo": "x"}}, {"branches": {"repo": "o/x", "tag": "fixed"}}):
            with self.assertRaises(ValueError):
                cicd.tenant_spec(tenant(mode="prebuilt", image=bad))
        with self.assertRaises(ValueError):
            cicd.tenant_spec(tenant(mode="wrapped", image={"branches": {"repo": "o/x"}}))

    def test_set_image_fields(self):
        out = cicd.set_image_fields(self.CFG, tag="feat-x", digest="sha256:" + "e" * 64)
        img = yaml.safe_load(out)["spec"]["image"]
        self.assertEqual((img["tag"], img["digest"]), ("feat-x", "sha256:" + "e" * 64))
        self.assertIn("# keep me", out)
        self.assertEqual(yaml.safe_load(out)["spec"]["service"], {"name": "x", "port": 8080})
        flow = "spec:\n  image: {repository: r/x, tag: '1', digest: sha256:aaa}\n  tag: other\n"
        out = cicd.set_image_fields(flow, tag="2")
        self.assertEqual(yaml.safe_load(out)["spec"]["image"]["tag"], "2")
        self.assertEqual(yaml.safe_load(out)["spec"]["tag"], "other")
        block = "spec:\n  image:\n    repository: r\n    digest: sha256:a\n  test:\n    tag: keep\n"
        with self.assertRaises(ValueError):             # no tag line inside the image block: never edits another block
            cicd.set_image_fields(block, tag="2")

    def test_branch_tag_becomes_its_iac_branch(self):
        out = self.run_check()
        self.assertIn("src/feat-big-thing", self.iac_branches())
        img = yaml.safe_load(git(self.bare, "show", "src/feat-big-thing:cicd.yaml"))["spec"]["image"]
        self.assertEqual((img["tag"], img["digest"]), ("feat-big-thing", self.tags["feat-big-thing"]))
        msg = git(self.bare, "log", "-1", "--format=%B", "src/feat-big-thing")
        for t in ("Source-Repo: john/src", "Source-Branch: feat/Big_Thing", f"Source-Commit: {'c' * 40}", "Image-Tag: feat-big-thing"):
            self.assertIn(t, msg)
        self.assertEqual(git(self.bare, "rev-parse", "src/feat-big-thing~1"), git(self.bare, "rev-parse", "main"))
        self.assertTrue(any("src/feat-big-thing" in x for x in out), out)
        self.assertEqual(self.run_check(), [])                                 # nothing moved: nothing written

    def test_moved_tag_rebuilds_on_dev_and_gone_branch_is_removed(self):
        self.run_check()
        self.tags["feat-big-thing"] = "sha256:" + "2" * 64
        self.run_check()
        img = yaml.safe_load(git(self.bare, "show", "src/feat-big-thing:cicd.yaml"))["spec"]["image"]
        self.assertEqual(img["digest"], "sha256:" + "2" * 64)
        self.assertIn("Previous-Digest: sha256:" + "1" * 64, git(self.bare, "log", "-1", "--format=%B", "src/feat-big-thing"))
        self.assertEqual(git(self.bare, "rev-list", "--count", "main..src/feat-big-thing"), "1")
        self.source_branches = ["master"]
        self.run_check()
        self.assertEqual(self.deleted, ["src/feat-big-thing"])

    def test_branch_without_an_image_waits(self):
        self.source_branches.append("wip")
        self.run_check()
        self.assertNotIn("src/wip", self.iac_branches())

    def test_unreadable_source_removes_nothing(self):
        self.run_check()
        real = self.api
        self.api_override = lambda *a, **k: (404, "no") if a[2].startswith("/repos/john/src/") else real(*a, **k)
        cicd.api = self.api_override
        out = self.run_check()
        self.assertIn("src/feat-big-thing", self.iac_branches())
        self.assertTrue(any("needs read access" in x for x in out), out)
