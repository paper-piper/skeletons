"""Checks that the scan sees every commit that GitHub still shows.

Run with: python3 -m unittest discover tests
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skills", "skeletons", "scripts"))
import scan  # noqa: E402

# Put together at runtime, so that no secret scanner mistakes this file for a leak.
KEY = "AKIA" + "Q7RZ2M5XK9TB4WNC"
LEAK = "key = '%s'" % KEY
FIXED = "key = process.env.KEY"

GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@users.noreply.github.com",
}


class EveryCommit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, GIT_ENV)
        env.start()
        self.addCleanup(env.stop)
        self.tmp, self.repo, self.time = tmp.name, os.path.join(tmp.name, "repo"), 1700000000
        self.mirror_fails = False
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        self.commit("README.md", "hello")

    def git(self, *args):
        self.time += 86400  # commits need different dates, because the scan relies on their order
        date = "%d +0000" % self.time
        p = subprocess.run(["git", "-C", self.repo, *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=dict(os.environ, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date))
        return p.stdout.decode().strip()

    def commit(self, path, text):
        with open(os.path.join(self.repo, path), "w") as f:
            f.write(text + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "Change " + path)

    def squash_merge(self, number):
        """Squash the feature branch into main and delete it. Its own commits stay in refs/pull, as on GitHub."""
        self.git("update-ref", "refs/pull/%d/head" % number, "feature")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--squash", "feature")
        self.git("commit", "-q", "-m", "Add feature (#%d)" % number)
        self.git("branch", "-q", "-D", "feature")

    def merge(self, path, base, ours, theirs, result):
        """Merge a branch that changed the same file, resolving the conflict as `result`."""
        self.commit(path, base)
        self.git("checkout", "-q", "-b", "feature")
        self.commit(path, theirs)
        self.git("checkout", "-q", "main")
        self.commit(path, ours)
        self.git("merge", "-q", "-s", "ours", "--no-commit", "feature")
        self.commit(path, result)

    def scan(self, *argv):
        """Run the whole program, with self.repo standing in for the user's only repo on GitHub."""
        run = scan.run

        def fake_run(cmd, **kw):
            if cmd[0] == "gh":  # gh repo clone me/app TARGET -- FLAGS
                if self.mirror_fails and "--mirror" in cmd:  # like a clone that was killed half way
                    os.makedirs(os.path.join(cmd[4], "objects"))
                    return subprocess.CompletedProcess(cmd, 1, b"", b"")
                cmd = ["git", "clone", *cmd[6:], self.repo, cmd[4]]
            return run(cmd, **kw)

        def fake_gh_json(*args):
            return {"login": "me"} if args[0] == "api" else [{"name": "app", "visibility": "PUBLIC", "diskUsage": 1}]

        out = io.StringIO()
        with mock.patch.object(scan, "run", fake_run), mock.patch.object(scan, "gh_json", fake_gh_json), \
                mock.patch.object(scan.shutil, "which", return_value="found"), \
                mock.patch.object(tempfile, "tempdir", self.tmp), \
                mock.patch.object(sys, "argv", ["scan.py", *argv]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            scan.main()
        return out.getvalue()

    def findings(self):
        result = json.loads(self.scan("--json"))
        self.assertEqual(result["skipped"], [])
        return result["repos"][0]["findings"]

    def test_key_that_only_a_squashed_pull_request_has(self):
        self.git("checkout", "-q", "-b", "feature")
        self.commit("pay.js", LEAK)
        self.commit("pay.js", FIXED)
        self.squash_merge(7)
        finding, = self.findings()
        self.assertEqual((finding["paths"], finding["pull_request"]), (["pay.js"], 7))
        self.assertIn("only in pull request #7", self.scan())

    def test_commit_on_a_branch_wins_over_the_pull_request(self):
        self.git("checkout", "-q", "-b", "feature")
        self.commit("pay.js", LEAK)
        self.squash_merge(7)
        squashed = self.git("rev-parse", "--short", "HEAD")
        self.commit("pay.js", FIXED)
        finding, = self.findings()
        self.assertEqual((finding["first_commit"], finding["pull_request"]), (squashed, None))

    def test_key_added_by_the_merge_commit_itself(self):
        self.merge("my config.js", "mode = 1", ours="mode = 2", theirs="mode = 3", result="mode = 4\n" + LEAK)
        finding, = self.findings()
        self.assertEqual((finding["paths"], finding["still_in_latest"]), (["my config.js"], True))

    def test_merge_does_not_count_the_same_people_again(self):
        people = '{"first_name": "Dana", "last_name": "Levi"},\n' * 2  # 4 personal fields, and 5 make a finding
        self.merge("team.json", "[\n]", ours="[\n{},\n]", theirs="[\n" + people + "]", result="[\n{},\n" + people + "]")
        self.assertEqual(self.findings(), [])

    def test_rewritten_history_does_not_hide_the_pull_request(self):
        self.commit("pay.js", LEAK)
        leaked = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/pull/7/head", leaked)
        self.git("reset", "-q", "--hard", "HEAD~")
        self.commit("pay.js", FIXED)
        # git filter-repo can leave this behind. Git then shows the new commit whenever it reads the old one.
        self.git("replace", leaked, "HEAD")
        finding, = self.findings()
        self.assertEqual(finding["pull_request"], 7)

    def test_leak_removed_from_a_file_that_is_still_there(self):
        private_key = "-----BEGIN %s-----\n%s\n-----END %s-----" % ("PRIVATE KEY", "Qx7Zr2Lm9T" * 6, "PRIVATE KEY")
        people = "first_name,email\n" + "\n".join("Dana,dana%d@mail-host.org" % i for i in range(5))

        def labels():
            return {f["type"]: (f["still_in_latest"], f["pull_request"]) for f in self.findings()}

        self.commit("team.csv", "first_name,email")
        self.git("checkout", "-q", "-b", "feature")
        for path, leak, fixed in ("deploy.js", private_key, FIXED), ("team.csv", people, "first_name,email"):
            self.commit(path, leak)
            self.commit(path, fixed)
        self.squash_merge(7)
        self.assertEqual(labels(), {"Private key": (False, 7), "Personal data": (False, 7)})

        self.commit("deploy.js", private_key)
        self.commit("team.csv", people)
        self.assertEqual(labels(), {"Private key": (True, None), "Personal data": (True, None)})

    def test_branches_are_checked_even_if_the_pull_requests_cannot_be_downloaded(self):
        self.commit("pay.js", LEAK)
        self.mirror_fails = True
        result = json.loads(self.scan("--json"))
        self.assertEqual([f["paths"] for f in result["repos"][0]["findings"]], [["pay.js"]])
        self.assertIn("could not download the pull requests", result["skipped"][0]["reason"])

    def test_clones_are_deleted_afterwards(self):
        for self.mirror_fails in False, True:
            self.scan()
            self.assertEqual(os.listdir(self.tmp), ["repo"])


if __name__ == "__main__":
    unittest.main()
