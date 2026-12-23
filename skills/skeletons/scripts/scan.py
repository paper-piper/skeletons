#!/usr/bin/env python3
"""skeletons: find the secrets and personal data you left in your own GitHub repos.

Read-only. Needs only git, the GitHub CLI (gh) and Python 3.8+.
Secret values are never printed or written to disk by this script.
"""
import argparse
import concurrent.futures as futures
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
ORDER = [CRITICAL, HIGH, MEDIUM, LOW]
MAX_LINE = 20000

# (name, severity, pattern). The secret is group "s" when present, else the whole match.
RULES = [
    ("Private key", CRITICAL, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS access key", CRITICAL, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", CRITICAL, r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ("Anthropic API key", CRITICAL, r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI API key", CRITICAL, r"\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{32,}"),
    ("Stripe live key", CRITICAL, r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ("Slack token", CRITICAL, r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("SendGrid key", CRITICAL, r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("npm token", CRITICAL, r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("Hugging Face token", CRITICAL, r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("Slack webhook", HIGH, r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    ("Discord webhook", HIGH, r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}"),
    ("Telegram bot token", HIGH, r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ("Database URL with password", HIGH,
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@'\"]*:(?P<s>[^\s@'\"]{3,})@(?P<host>[^\s/:'\"]+)"),
    # Browser Firebase and Maps keys are public by design, so this needs a human look.
    ("Google API key", MEDIUM, r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    ("Hardcoded credential", HIGH,
     r"(?i)[\w-]*(?:secret|passw(?:or)?d|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|_sk)"
     r"[\w-]*[\"']?\s*(?::(?!:)|=(?!=)|\|\||\?\?)\s*[\"'`](?P<s>[^\s\"'`]{8,200})[\"'`]"),
]
RULES = [(n, s, re.compile(p)) for n, s, p in RULES]
# A cheap test that nearly every clean line fails, so the rules above rarely run.
HINT = re.compile(r"(?i)private key|akia|asia|gh[pousr]_|github_pat|sk-|k_live|xox|sg\.|npm_|hf_|hooks\.|webhooks|:aa|://|aiza|"
                  r"secret|passw|api[_-]?key|token|private[_-]?key|_sk")

KEY_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}|Proc-Type:")
PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*+|\.+|<.*>|\$\{?.*|\{\{?.*|%.*%|process\.env.*|os\.environ.*)$|"
    r"^pk\.eyJ|your[_-]|example|placeholder|changeme|change[_-]me|dummy|redacted|insert|todo|sample|lorem|fake|mock|test[_-]?(?:key|token|secret|pass)")
LOCAL_HOST = re.compile(r"(?i)^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|db|database|postgres|mysql|mongo|redis|host|.*example.*|.*\$.*|<.*)$")
SKIP_PATH = re.compile(
    r"(?:^|/)(?:node_modules|vendor|bower_components|\.venv|venv|site-packages|dist|build|\.next|__pycache__)/|"
    r"(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|go\.sum|\.min\.(?:js|css)|\.map|\.svg)$")
RISKY_FILES = [
    ("Env file", HIGH, re.compile(r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|test)[\w-]+)?$")),
    ("SSH private key file", CRITICAL, re.compile(r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$")),
    ("Key store", HIGH, re.compile(r"\.(?:p12|pfx|jks|keystore)$")),
    ("Database file", MEDIUM, re.compile(r"\.(?:sqlite3?|db|mdb|accdb|dump|bak)$")),
]
DATA_FILE = re.compile(r"\.(?:json|csv|tsv|xlsx?|sql|ndjson)$")
NOT_DATA = re.compile(r"(?:^|/)(?:package|tsconfig[\w.-]*|extensions|settings[\w.-]*|manifest|composer|vercel|components|launch|\.[\w.-]+)\.json$")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
PHONE = re.compile(r"(?<![\w.-])(?:\+\d{1,3}[ -]?)?\(?\d{2,4}\)?[ -]\d{3,4}[ -]?\d{3,4}(?![\w.-])")
PERSON_KEY = re.compile(r"(?i)[\"']?\b(?:first[_ ]?name|last[_ ]?name|full[_ ]?name|surname|phone(?:[_ ]?number)?|birth(?:day|[_ ]?date)|passport|ssn|national[_ ]?id|home[_ ]?address)\b[\"']?\s*[:,\t]")


def run(cmd, **kw):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def remove(folder):
    """Delete a clone. Git makes its data files read-only, and Windows refuses to delete those."""
    def make_writable_and_retry(delete, path, _):
        try:
            os.chmod(path, 0o600)
            delete(path)
        except Exception:
            pass  # a file that can't be deleted must not stop the scan
    shutil.rmtree(folder, onerror=make_writable_and_retry)


def die(message):
    sys.exit("skeletons: " + message)


def gh_json(*args):
    p = run(["gh", *args])
    if p.returncode:
        die("gh failed: " + p.stderr.decode(errors="replace").strip())
    return json.loads(p.stdout)


def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())


def redact(rule, value):
    """Enough to recognise the secret, never enough to use it."""
    if rule == "Private key":
        return "[private key]"
    if rule in ("Hardcoded credential", "Database URL with password") or "webhook" in rule:
        return "[%d characters hidden]" % len(value)
    return "%s… [%d characters]" % (value[:4], len(value))


def mask_email(e):
    name, _, domain = e.partition("@")
    return name[:1] + "***@" + domain


def find_secrets(line):
    if not HINT.search(line):
        return
    taken = []
    for name, severity, rx in RULES:
        for m in rx.finditer(line):
            groups = m.groupdict()
            value = groups.get("s") or m.group(0)
            start, end = m.span("s") if groups.get("s") else m.span()
            if any(start < b and end > a for a, b in taken):
                continue  # a more specific rule already claimed this text
            if name != "Private key" and PLACEHOLDER.search(value):
                continue
            if groups.get("host") and LOCAL_HOST.match(groups["host"]):
                continue
            if name == "Hardcoded credential":
                if entropy(value) < 2.8 or re.match(r"^(?:https?:|/|\.{1,2}/|#|--)", value):
                    continue
                if re.match(r"^[a-z]+(?:[-_. ][a-z]+)*$|^[A-Z]+(?:_[A-Z]+)*$|^[a-z]+(?:[A-Z][a-z]+)+$", value):
                    continue  # identifiers and labels, not credentials
            taken.append((start, end))
            yield name, severity, value


def git_lines(cmds):
    """The output of several git commands, one after the other, as a single stream of lines."""
    for cmd in cmds:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        yield from proc.stdout
        proc.stdout.close()
        if proc.wait():
            raise RuntimeError("git could not read the history")


def scan_repo(name, git_dir, history=True):
    # An old filter-repo run can leave refs/replace/*, which would show the cleaned commits in place of the leaked ones.
    git = ["git", "--no-replace-objects", "-c", "core.quotepath=off", "--git-dir", git_dir]
    if run(git + ["rev-parse", "--verify", "HEAD"]).returncode:
        return {"repo": name, "findings": [], "review_files": [], "empty": True}

    secrets = {}  # (rule, value) -> details; the value never leaves this function
    people, emails, files_seen = {}, set(), {}
    # --cc adds what a merge commit changed by itself, like a key pasted in while resolving a conflict.
    cmd = git + ["log", "-p", "--cc", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
                 "--format=%x01%h%x02%as%x02%ae%x02%S"]
    # Without history, diff the current tree against nothing.
    if history:
        # Commits that only a pull request still has go first, so that a commit on a branch wins as first_commit.
        cmds = [cmd + ["--glob=refs/pull/*", "--not", "--exclude=refs/pull/*", "--all"],
                cmd + ["--exclude=refs/pull/*", "--all"]]
    else:
        empty = run(git + ["hash-object", "-t", "tree", "/dev/null"]).stdout.decode().strip()
        cmds = [git + ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", empty, "HEAD"]]

    commit, date, path, skip, in_hunk, added = "HEAD", "", "", False, False, b"+"
    pending_key = 0  # lines left to find real key material after a private key header
    pull_requests = {}  # commit -> pull request number, for commits that no branch or tag has
    for raw in git_lines(cmds):
        if raw[:1] == b"\x01":
            commit, date, email, ref = raw[1:].decode(errors="replace").rstrip("\n").split("\x02")
            in_hunk = False
            pull = re.match(r"refs/pull/(\d+)/", ref)
            if pull:
                pull_requests[commit] = int(pull.group(1))
            if email and "noreply" not in email and "@" in email:
                emails.add(email.lower())
        elif raw.startswith((b"diff --git ", b"diff --cc ")):
            in_hunk, pending_key = False, 0
            header = raw.decode(errors="replace").rstrip("\n")
            # A merge names the file once, without the a/ and b/ prefixes.
            path = header[10:] if header.startswith("diff --cc ") else header.split(" b/", 1)[-1]
            skip = bool(SKIP_PATH.search(path))
        elif raw.startswith(b"@@"):
            in_hunk = True
            # A merge has one +/- column per parent, and a line is new only if all of them are a +.
            added = b"+" * (len(raw) - len(raw.lstrip(b"@")) - 1)
        elif not in_hunk:
            if raw.startswith(b"new file mode") and not skip:
                files_seen[path] = (commit, date)  # newest first, so this ends on the oldest
        elif raw.startswith(added) and not skip:
            line = raw[len(added):MAX_LINE].decode(errors="replace")
            found = list(find_secrets(line))
            if any(rule == "Private key" for rule, _, _ in found):
                pending_key = 4
            has_body = pending_key and KEY_BODY.search(line)
            pending_key = 0 if has_body else max(0, pending_key - 1)
            # Docs often show the header with "..." under it, so wait for the key itself.
            found = [f for f in found if f[0] != "Private key"]
            if has_body:
                found.append(("Private key", CRITICAL, has_body.group()))
            for rule, severity, value in found:
                # The header of every private key is identical, so tell keys apart by path.
                key = (rule, path if rule == "Private key" else value)
                hit = secrets.setdefault(key, {"severity": severity, "paths": set(), "values": set()})
                hit["paths"].add(path)
                hit["values"].add(value)
                hit["commit"], hit["date"] = commit, date
            if DATA_FILE.search(path) and not NOT_DATA.search(path):
                p = people.setdefault(path, {"emails": {}, "phones": {}, "fields": {}, "keys": 0})
                fields = PERSON_KEY.findall(line)
                p["keys"] += len(fields)
                for kind, texts in ("emails", EMAIL.findall(line)), ("phones", PHONE.findall(line)), ("fields", fields):
                    p[kind].update(dict.fromkeys(texts, (commit, date)))

    def still_has(path, texts, *patterns):
        """Whether the latest version of a file has any of these texts, which the patterns found in its history."""
        lines = run(git + ["cat-file", "blob", "HEAD:" + path]).stdout.splitlines()
        return any(text in texts for raw in lines for rx in patterns
                   for text in rx.findall(raw[:MAX_LINE].decode(errors="replace")))

    now = set(run(git + ["ls-tree", "-r", "--name-only", "HEAD"]).stdout.decode(errors="replace").splitlines())
    findings = []
    for (rule, value), hit in secrets.items():
        if rule == "Private key":
            live = still_has(value, hit["values"], KEY_BODY)
        else:
            # The pattern goes through stdin so the secret never shows up in a process list.
            live = run(git + ["grep", "-q", "-F", "-f", "-", "HEAD"], input=value.encode()).returncode == 0
        findings.append({
            "type": rule, "severity": hit["severity"], "preview": redact(rule, value),
            "paths": sorted(hit["paths"])[:5], "first_commit": hit["commit"], "first_date": hit["date"],
            "still_in_latest": live})

    for path, (c, d) in files_seen.items():
        for rule, severity, rx in RISKY_FILES:
            if rx.search(path):
                findings.append({"type": rule, "severity": severity, "preview": os.path.basename(path), "paths": [path],
                                 "first_commit": c, "first_date": d, "still_in_latest": path in now})
                break
    for path, p in people.items():
        counts = {"emails": len(p["emails"]), "phone numbers": len(p["phones"]), "personal fields": p["keys"]}
        proof = {}  # the data that makes this a finding -> the oldest commit that has it
        for kind, n in zip(("emails", "phones", "fields"), counts.values()):
            if n >= 5:
                proof.update(p[kind])
        if proof:
            c, d = min(proof.values(), key=lambda v: (v[0] in pull_requests, v[1]))
            findings.append({
                "type": "Personal data", "severity": HIGH, "paths": [path], "first_commit": c, "first_date": d,
                "preview": ", ".join("%d %s" % (n, k) for k, n in counts.items() if n),
                "still_in_latest": still_has(path, proof, EMAIL, PHONE, PERSON_KEY)})
    if emails:
        findings.append({
            "type": "Email in commits", "severity": LOW, "paths": [], "first_commit": "", "first_date": "",
            "preview": ", ".join(mask_email(e) for e in sorted(emails)[:5]), "still_in_latest": True})
    for f in findings:
        # Set only when nothing but a pull request still has it.
        f["pull_request"] = None if f["still_in_latest"] else pull_requests.get(f["first_commit"])

    findings.sort(key=lambda f: (ORDER.index(f["severity"]), not f["still_in_latest"], f["type"], f["paths"]))
    flagged = {p for f in findings for p in f["paths"]}
    # Names have no pattern. These files are listed so that Claude can look at them.
    review = sorted(p for p in people if p in now and p not in flagged)
    return {"repo": name, "findings": findings, "review_files": review[:20]}


def grade(counts):
    if counts[CRITICAL]:
        return "F"
    if counts[HIGH]:
        return "D" if counts[HIGH] > 2 else "C"
    return "B" if counts[MEDIUM] else "A"


def color(text, code):
    return "\033[%sm%s\033[0m" % (code, text) if sys.stdout.isatty() and "NO_COLOR" not in os.environ else text


SKULL = r"""
      .-""-.
     / _  _ \
     |(_)(_)|     S K E L E T O N S
     (_ /\ _)     what's in your GitHub closet?
      |====|
      '-..-'
"""
PAINT = {CRITICAL: "1;31", HIGH: "31", MEDIUM: "33", LOW: "2"}


def report(result):
    print(color(SKULL, "1"))
    for r in result["repos"]:
        serious = [f for f in r["findings"] if f["severity"] != LOW]
        if not serious:
            continue
        print(color(r["repo"], "1"))
        for f in serious:
            where = f["paths"][0] if f["paths"] else ""
            state = ("in the latest version" if f["still_in_latest"] else
                     "only in pull request #%d" % f["pull_request"] if f["pull_request"] else
                     "deleted, but still in history")
            print("  %s %s  %s" % (color("%-8s" % f["severity"], PAINT[f["severity"]]), f["type"], f["preview"]))
            print("           %s  (%s%s)" % (where, "since %s, " % f["first_date"] if f["first_date"] else "", state))
        print()
    c = result["counts"]
    clean = sum(1 for r in result["repos"] if all(f["severity"] == LOW for f in r["findings"]))
    n = len(result["repos"])
    print("%d repo%s checked, %d clean" % (n, "" if n == 1 else "s", clean))
    print("%d critical, %d high, %d medium" % (c[CRITICAL], c[HIGH], c[MEDIUM]))
    exposed = sum(1 for r in result["repos"] for f in r["findings"] if f["type"] == "Email in commits")
    if exposed:
        print("Repos with an email address in their commits: %d" % exposed)
    for s in result["skipped"]:
        print("skipped %s: %s" % (s["repo"], s["reason"]))
    print("\nCloset grade: " + color(result["grade"], "1;32" if result["grade"] in "AB" else "1;31"))


def main():
    ap = argparse.ArgumentParser(description="Find secrets and personal data in your own GitHub repos.")
    ap.add_argument("repos", nargs="*", help="only these repos of yours (default: every public, non-fork repo)")
    ap.add_argument("--path", help="scan one local git repo instead of GitHub")
    ap.add_argument("--private", action="store_true", help="include your private repos too")
    ap.add_argument("--no-history", action="store_true", help="only look at the latest version")
    ap.add_argument("--max-mb", type=int, default=500, help="skip repos bigger than this (default 500)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of the report")
    a = ap.parse_args()
    if not shutil.which("git"):
        die("git is not installed")

    done, skipped = [], []
    if a.path:
        p = run(["git", "-C", a.path, "rev-parse", "--absolute-git-dir"])
        if p.returncode:
            die("%s is not a git repo" % a.path)
        done.append(scan_repo(os.path.basename(os.path.abspath(a.path)), p.stdout.decode().strip(), not a.no_history))
    else:
        if not shutil.which("gh"):
            die("the GitHub CLI is not installed: https://cli.github.com")
        me = gh_json("api", "user")["login"]
        repos = gh_json("repo", "list", me, "--limit", "1000", "--source", "--json", "name,visibility,diskUsage")
        if a.repos:
            wanted = {r.split("/")[-1].lower() for r in a.repos}
            foreign = [r for r in a.repos if "/" in r and r.split("/")[0].lower() != me.lower()]
            if foreign:
                die("only your own repos can be scanned, not " + ", ".join(foreign))
            repos = [r for r in repos if r["name"].lower() in wanted]
            missing = wanted - {r["name"].lower() for r in repos}
            if missing:
                die("not found among your repos: " + ", ".join(sorted(missing)))
        elif not a.private:
            repos = [r for r in repos if r["visibility"] == "PUBLIC"]

        tmp = tempfile.mkdtemp(prefix="skeletons-")

        def job(r):
            full = "%s/%s" % (me, r["name"])
            if r["diskUsage"] > a.max_mb * 1024:
                return None, {"repo": full, "reason": "%d MB, over the --max-mb limit" % (r["diskUsage"] // 1024)}
            work = os.path.join(tmp, r["name"])
            target, missed = os.path.join(work, "mirror.git"), None
            clone = ["gh", "repo", "clone", full]
            try:
                # A mirror includes refs/pull/*, where the commits of squashed and closed pull requests stay public.
                if a.no_history or run(clone + [target, "--", "--mirror", "--quiet"]).returncode:
                    # A mirror can be far bigger than a plain clone and fail where that works, so still check the branches.
                    target = os.path.join(work, "bare.git")  # the failed clone may have left files behind
                    if run(clone + [target, "--", "--bare", "--quiet"]).returncode:
                        return None, {"repo": full, "reason": "could not clone"}
                    if not a.no_history:
                        missed = {"repo": full, "reason": "could not download the pull requests, "
                                                          "so only branches and tags were checked"}
                return dict(scan_repo(full, target, not a.no_history), visibility=r["visibility"]), missed
            except Exception as e:
                return None, {"repo": full, "reason": "scan failed (%s)" % type(e).__name__}
            finally:
                remove(work)
                print("  checked " + full, file=sys.stderr)

        try:
            with futures.ThreadPoolExecutor(4) as pool:
                for ok, bad in pool.map(job, repos):
                    if ok:
                        done.append(ok)
                    if bad:
                        skipped.append(bad)
        finally:
            remove(tmp)

    counts = {s: sum(1 for r in done for f in r["findings"] if f["severity"] == s) for s in ORDER}
    done.sort(key=lambda r: [-sum(f["severity"] == s for f in r["findings"]) for s in ORDER])
    result = {"grade": grade(counts), "counts": counts, "repos": done, "skipped": skipped}
    if a.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        report(result)


if __name__ == "__main__":
    main()
