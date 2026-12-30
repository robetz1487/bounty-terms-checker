# Bounty Terms Checker

**Screen a bug bounty program before you spend days auditing it.**

Program pages advertise headline rewards. The traps — submission fees,
credits charged to new accounts, deposits, identity verification, dead
contacts, closed programs — hide in the fine print or in the platform's
submission form. This tool reads a program's published terms and flags those
traps with quoted evidence, so you can decide in a minute whether a target
is worth your time.

Born from real losses: a "no KYC" program that required identity
verification for new accounts plus a 100-credit submission fee, discovered
only after the audit was done and the report was written.

## What it checks

- ✗ **Blockers** — submission fees, deposits/stakes, credits or reputation
  gates, KYC / identity verification, closed or archived programs
- ! **Warnings** — discretionary or unpublished reward amounts
- ✓ **Good signs** — free submission stated, no-KYC stated, safe harbour,
  published reward amounts
- ℹ **Info** — known-issues list, PoC requirement, security contacts found

Negations are handled: "no submission fee" and "KYC not required" are read
as good signs, not blockers. When a page says "no KYC" in one place and
requires identity verification in another, both are reported — that conflict
is exactly the trap.

## Install

```bash
pip install bounty-terms-checker
```

Or run from source with zero dependencies (Python 3.9+):

```bash
git clone https://github.com/robetz1487/bounty-terms-checker
cd bounty-terms-checker
PYTHONPATH=src python3 -m bounty_terms_checker.cli examples/trap-program.txt
```

## Usage

```bash
# Check a program page by URL
bounty-terms-checker https://example.com/security/bug-bounty

# Check a saved page or terms file
bounty-terms-checker program-terms.html

# Markdown or JSON output
bounty-terms-checker program-terms.txt --format markdown
bounty-terms-checker program-terms.txt --format json

# Fail scripts/CI when blockers are found
bounty-terms-checker program-terms.txt --strict
```

Example output for a trap program:

```
Score:  0/100
Verdict: CAUTION — blockers found: Submission fee, Deposit / stake required,
         Credits / reputation gate, KYC / identity verification.

[✗] Submission fee
    "…Novice researchers pay a submission fee of 100 credits per report…"
    → Submitting is not free. Confirm the exact cost before auditing.
```

## The one rule this tool cannot replace

Published terms are only half the picture. Platform-level requirements for
a brand-new account — identity verification, credits, deposits — often
appear **only in the submission form**, after you have done the work.
Before auditing any target:

1. Create the account.
2. Walk the submission path to the final form.
3. Confirm: no fee, no deposit, no credits, no identity check.
4. Only then start the audit.

## Contributing

New trap patterns welcome. Add a signal in
`src/bounty_terms_checker/checker.py`, an example in `examples/`, and a test
in `tests/`. Real-world wording from programs that burned you is the most
valuable contribution.

## License

MIT
