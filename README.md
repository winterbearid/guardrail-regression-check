# Guardrail Regression Check

A [Chainguard Check](https://www.chainguard.dev/docs/chainguard/checks)
that stops the three shortcuts that quietly remove a security boundary
from a pull request — especially the ones a coding agent takes to make
a failing test go green:

1. **A hardcoded secret is added** — private key, cloud/API token, or an
   assigned password/key value.
2. **A security test is deleted, skipped, or gutted** — test file
   removed, `@pytest.mark.skip` / `.skip(` added, a security test
   function or its assertions removed.
3. **Authorization is loosened** — allow-any permissions, a dropped
   ownership/permission guard, TLS verification disabled, wildcard
   CORS, or a resource switched to public.

**The twist:** if one pull request loosens authorization *and* weakens
the tests that guard it, the Check escalates it as a **compound
regression**. Either change alone might be a legitimate refactor; both
together are how a protection gets removed to make a failing security
test pass instead of fixing the bug.

Built for **Checkmate: The Chainguard Checks Hackathon** (WeMakeDevs),
track *Secure Your Project with Checks* / *Keep Your Agent in Check*,
by SUPRIADI A ([@winterbearid](https://github.com/winterbearid)).

## How it works

- **Diff-aware, not repo-wide.** It reads only the lines the pull
  request adds or removes, compared with `CHAINGUARD_BASE_REVISION`
  (the base commit Chainguard Checks provides). Pre-existing problems
  in old code never block an unrelated PR, so it can be adopted in a
  repo that is not clean yet.
- **Points at the problem.** Every finding is a GitHub annotation with
  file and line, plus a Markdown summary that tells a human — or a
  coding agent — exactly how to fix it.
- **Passes when there is nothing to look at.** An empty diff, a docs
  change, or a first commit passes.
- **No network access, no credentials.** The Check declares no
  `network.egress` at all. It needs only the `git` and `python-3.13`
  packages and uses the Python standard library.
- **Placeholders pass.** `os.environ[...]`, `your-password-here`, and
  similar placeholders are not flagged.

This is not a replacement for a full secret scanner (for example the
gitleaks example in the official checks-examples) or your test suite.
It is the guardrail that notices when a PR *removes* a protection —
something a scanner over the final tree cannot see, because the guard
and its test are simply gone.

## Use it in your repo

You need a public or private repo on github.com with Chainguard Checks
turned on (free Starter plan, no credit card):

```sh
brew install chainguard-dev/tap/chainctl   # or see the install guide
chainctl develop init                      # sign in, link GitHub, enable Checks
```

Then copy two things into your repo — the Check definition and the
scanner script:

```sh
mkdir -p .chainguard checks
cp /path/to/this/repo/.chainguard/ci.yaml .chainguard/ci.yaml
cp /path/to/this/repo/checks/guardrail.py checks/guardrail.py
chainctl checks validate .
git add .chainguard/ci.yaml checks/guardrail.py
git commit -m "Add Guardrail Regression Check"
git push -u origin add-guardrail-check
```

Open the pull request and look for **Chainguard Checks (presubmit)**.
To block merging until it passes, make that summary check a required
status check on your default branch only.

### Configuration

- `GUARDRAIL_EXCLUDE` — comma-separated path prefixes to skip.
  Default: `.chainguard/`, `checks/guardrail.py`, `tests/fixtures/`.
  Set it under `vars:` in `.chainguard/ci.yaml` if your layout differs.
- Run it locally against any base: `python3 checks/guardrail.py --base HEAD~1`
  or feed it a diff: `python3 checks/guardrail.py --diff-file pr.diff`.

## Best save (planted problem, declared)

The demo problem is **planted on purpose**, as the hackathon rules
allow when declared here. On the `best-save-demo` branch, one commit
does the classic agent shortcut in `src/app.py`: it hardcodes a fake
secret, removes the `check_ownership` guard, and deletes
`tests/test_auth_invoice.py`. The Check fails that push with findings
across all four kinds (secret, authz-loosened, test-weakened, and the
compound escalation), each with
file and line. The next commit restores the guard and the test and
reads the key from the environment; the Check passes. The Check itself
is never changed to let the problem through.

Reproduce it locally without GitHub:

```sh
python3 demo/run_demo.py
python3 -m unittest discover -s tests -v
```

## Limitations (honest list)

- Pattern-based, like every fast guardrail: a secret split across
  lines or built at runtime will not be caught. Pair it with a real
  secret scanner for defence in depth.
- Authz detection covers common guard names and allow-any switches
  across Python/JS/Java/Go idioms; a bespoke guard with an unusual
  name may need a pattern added in `checks/guardrail.py` (one regex).
- Renaming a security test file looks like a deletion. Restore it or
  explain the rename in the PR; that friction is intentional.

## License

MIT — see [LICENSE](LICENSE). Copy it, change it, put it in the
catalogue; credit is appreciated.

Live demo pull request: https://github.com/winterbearid/guardrail-regression-check/pull/1
