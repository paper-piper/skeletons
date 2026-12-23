![Skeletons: you deleted that API key. Git didn't.](assets/hero.png)

# Skeletons

You committed a key, noticed, and deleted it. It's still in your git history, and anyone can read it.

Skeletons is a Claude skill that searches every public repo you own, including every old commit and pull request, for secrets and personal data you left behind. Then it helps you fix them in the right order.

<img src="assets/demo.gif" alt="A skeleton falls out of a closet holding a leaked key, then the scan lists what it found" width="270">

## Install

In Claude Code:

```
/plugin marketplace add paper-piper/skeletons
/plugin install skeletons@skeletons
```

Then run `/skeletons`, or ask "did I leak anything on GitHub?"

You need `git`, Python 3.8 or newer, and the [GitHub CLI](https://cli.github.com) signed in. There is nothing else to install.

## What it looks like

This is a demo repo with made-up secrets:

```
demo-app
  critical AWS access key  AKIA… [20 characters]
           .env  (since 2026-12-23, deleted, but still in history)
  critical Stripe live key  sk_l… [32 characters]
           config.js  (since 2026-12-23, in the latest version)
  high     Database URL with password  [14 characters hidden]
           .env  (since 2026-12-23, deleted, but still in history)
  high     Personal data  8 emails, 8 phone numbers, 16 personal fields
           users.json  (since 2026-12-23, in the latest version)

Closet grade: F
```

Claude then reads the context around each result, drops the false alarms, and tells you what to do first.

## What it finds

- **Keys and tokens:** AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, SendGrid, npm, Hugging Face, Google, Telegram and Discord
- **Private keys**, `.env` files, key stores and committed databases
- **Hardcoded passwords** and database URLs with a password in them
- **Personal data:** files full of names, phone numbers, emails or birthdays
- **Your own email address** in commit metadata

## Is it safe to run?

- **It only reads.** The scan never changes a repo. Claude asks before every fix.
- **Secret values stay hidden.** The report shows a type, a file and a date. It never prints the value.
- **Only your repos.** It refuses to scan anyone else's.
- **It runs on your machine.** Repos are cloned to a temporary folder that is deleted afterwards. The report goes to Claude, with values hidden.

The scanner is [one Python file](skills/skeletons/scripts/scan.py) with no dependencies, so you can read it first.

## Use it without Claude

```bash
python3 skills/skeletons/scripts/scan.py              # all your public repos
python3 skills/skeletons/scripts/scan.py my-repo      # one repo
python3 skills/skeletons/scripts/scan.py --private    # private repos too
python3 skills/skeletons/scripts/scan.py --path .     # a local repo
```

Add `--json` for machine-readable output.

## Limits

It matches patterns, so it can miss things. An A means nothing matched, not that nothing leaked. For checks on every push, also turn on [GitHub push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection), or run [gitleaks](https://github.com/gitleaks/gitleaks) or [TruffleHog](https://github.com/trufflesecurity/trufflehog) in CI.

`--path` sees only the commits in that clone, and a normal clone leaves out pull requests. Scan the repo by name to include them.

If it found something you'd forgotten about, a star helps the next person find it.

## License

[MIT](LICENSE)
