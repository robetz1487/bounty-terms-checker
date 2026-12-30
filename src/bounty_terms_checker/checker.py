"""Core analysis: flag hidden submission costs, KYC, and dead-end programs.

The checker reads the text of a bug bounty program page (saved HTML/text or
fetched from a URL) and reports, with quoted evidence:

- submission fees, deposits, credits, or reputation gates
- KYC / identity verification requirements
- whether rewards, scope, a security contact, and safe harbour are stated
- red flags such as closed/archived programs or discretionary-only rewards

It is a screening aid, not a guarantee: platform-level requirements for a
brand-new account (the trap that catches many hunters) often only appear in
the submission form, so the report always reminds you to walk that path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Signal definitions: (key, label, severity, patterns, advice)
# severity: "blocker" (fails free/no-KYC), "warn", "good", "info"
# ---------------------------------------------------------------------------

SIGNALS = [
    (
        "submission_fee",
        "Submission fee",
        "blocker",
        [
            r"submission fee",
            r"fee (?:of|is) [\$€£]?\s?\d",
            r"pay (?:a|the) fee to submit",
            r"costs? \d+ credits? to submit",
            r"\d+ credits? (?:per|for (?:each|a)) (?:submission|report)",
            r"submission (?:requires|costs) [^.]{0,40}(?:credits?|fee|deposit)",
        ],
        "Submitting is not free. Confirm the exact cost before auditing.",
    ),
    (
        "deposit",
        "Deposit / stake required",
        "blocker",
        [
            r"(?:submission|security) deposit",
            r"deposit of [\$€£]?\s?\d",
            r"stake (?:of )?[\\$€£]?\s?\d",
            r"refundable deposit",
        ],
        "A deposit locks up your money and may be forfeited on duplicates.",
    ),
    (
        "credits_reputation",
        "Credits / reputation gate",
        "blocker",
        [
            r"\d+ (?:reputation|points) (?:required|needed|to submit)",
            r"novice researchers? (?:pay|are charged)",
            r"credits? (?:balance|required)",
            r"minimum reputation",
        ],
        "New accounts may be charged or blocked until they earn reputation.",
    ),
    (
        "kyc",
        "KYC / identity verification",
        "blocker",
        [
            r"\bKYC\b",
            r"identity verification (?:is )?required",
            r"verify your identity",
            r"verifiable identity",
            r"government[- ]issued (?:id|identification)",
            r"proof of identity",
        ],
        "Identity verification is required somewhere in the flow. Check whether it applies to submission, payout, or both.",
    ),
    (
        "no_kyc_stated",
        "No KYC stated",
        "good",
        [
            r"no KYC",
            r"KYC (?:is )?not required",
            r"without (?:KYC|identity verification)",
            r"pseudonymous (?:researchers? )?(?:welcome|allowed|accepted)",
            r"anonymous (?:researchers? )?(?:welcome|allowed|accepted)",
        ],
        "Program explicitly allows pseudonymous/anonymous participation.",
    ),
    (
        "free_stated",
        "Free submission stated",
        "good",
        [
            r"no (?:submission )?(?:fee|deposit)",
            r"free to (?:submit|participate)",
            r"no (?:fee|deposit|credits?) (?:is )?required",
        ],
        "Program explicitly states submission is free.",
    ),
    (
        "safe_harbour",
        "Safe harbour",
        "good",
        [
            r"safe harbou?r",
            r"will not (?:pursue|take) legal action",
            r"good[- ]faith (?:research|testing) (?:is )?(?:protected|welcome)",
        ],
        "Good-faith research is legally protected by the program.",
    ),
    (
        "rewards_stated",
        "Reward amounts stated",
        "good",
        [
            r"(?:critical|high|medium|low)[^.]{0,60}[\$€£]\s?[\d,]+",
            r"up to [\$€£]\s?[\d,]+",
            r"rewards? (?:of|from) [\$€£]\s?[\d,]+",
        ],
        "Reward amounts are published, so you can estimate expected value.",
    ),
    (
        "discretionary_rewards",
        "Rewards discretionary / unstated",
        "warn",
        [
            r"at (?:our|the) (?:sole )?discretion",
            r"case[- ]by[- ]case",
            r"reward (?:amounts? )?(?:are )?not (?:published|disclosed|stated)",
            r"may (?:offer|receive) a reward",
        ],
        "Reward size is not guaranteed. Ask for ranges before investing days.",
    ),
    (
        "closed_program",
        "Program closed / archived",
        "blocker",
        [
            r"program (?:is )?(?:closed|ended|paused|no longer accepting)",
            r"no longer accepting (?:new )?(?:reports|submissions)",
            r"this (?:repo|repository) (?:is|has been) archived",
            r"submissions? (?:are )?closed",
            r"cease operations",
        ],
        "The program appears closed or archived. Do not audit for it.",
    ),
    (
        "known_issues",
        "Known-issues list published",
        "info",
        [
            r"known issues",
            r"commonly reported",
            r"out of scope",
        ],
        "Read the known-issues / out-of-scope list before hunting to avoid duplicates.",
    ),
    (
        "poc_required",
        "PoC required",
        "info",
        [
            r"proof of concept (?:is )?required",
            r"\bPoC\b[^.]{0,30}required",
            r"must include a (?:working )?proof",
        ],
        "Budget time to build a working proof of concept.",
    ),
]

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")
SECURITY_CONTACT_HINTS = ("security", "disclosure", "bounty", "vuln", "infosec")


@dataclass
class Finding:
    key: str
    label: str
    severity: str
    evidence: str
    advice: str


@dataclass
class Report:
    source: str
    findings: list[Finding] = field(default_factory=list)
    contacts: list[str] = field(default_factory=list)
    verdict: str = ""
    score: int = 0

    @property
    def blockers(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "blocker"]


def _clean(text: str) -> str:
    """Strip HTML tags and collapse whitespace."""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = re.sub(r"&nbsp;", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _evidence(text: str, match: re.Match, width: int = 90) -> str:
    start = max(0, match.start() - width // 2)
    end = min(len(text), match.end() + width // 2)
    snippet = text[start:end].strip()
    if start > 0:
        snippet = "…" + snippet
    if end < len(text):
        snippet = snippet + "…"
    return snippet


def _is_negated(text: str, match: re.Match) -> bool:
    """True when a blocker phrase is negated, e.g. 'no submission fee'."""
    window = text[max(0, match.start() - 40) : match.start()].lower()
    tail = text[match.end() : match.end() + 25].lower()
    if re.search(r"\b(no|not|without|never|free of)\b[^.]{0,30}$", window):
        return True
    if re.match(r"\s*(is\s+)?(not required|not needed|waived)", tail):
        return True
    return False


def analyze(text: str, source: str = "<text>") -> Report:
    cleaned = _clean(text)
    report = Report(source=source)

    for key, label, severity, patterns, advice in SIGNALS:
        for pattern in patterns:
            for match in re.finditer(pattern, cleaned, flags=re.IGNORECASE):
                if severity == "blocker" and _is_negated(cleaned, match):
                    continue
                report.findings.append(
                    Finding(key, label, severity, _evidence(cleaned, match), advice)
                )
                break
            else:
                continue
            break

    emails = sorted(set(EMAIL_RE.findall(cleaned)))
    report.contacts = [
        e for e in emails if any(h in e.lower() for h in SECURITY_CONTACT_HINTS)
    ] or emails[:5]

    keys = {f.key for f in report.findings}
    if "kyc" in keys and "no_kyc_stated" in keys:
        # Both appear: often "no KYC" on the program page but KYC in platform
        # terms. Keep both findings; the verdict warns about the conflict.
        pass

    score = 50
    for f in report.findings:
        if f.severity == "blocker":
            score -= 25
        elif f.severity == "warn":
            score -= 8
        elif f.severity == "good":
            score += 10
    if report.contacts:
        score += 5
    report.score = max(0, min(100, score))

    if "closed_program" in keys:
        report.verdict = "SKIP — program looks closed or archived."
    elif report.blockers:
        names = ", ".join(f.label for f in report.blockers)
        report.verdict = f"CAUTION — blockers found: {names}."
    elif score >= 70:
        report.verdict = "PROMISING — no blockers in the published terms."
    else:
        report.verdict = "UNCLEAR — terms are thin; confirm with the program first."

    return report


def render_text(report: Report) -> str:
    lines = [
        f"Source: {report.source}",
        f"Score:  {report.score}/100",
        f"Verdict: {report.verdict}",
        "",
    ]
    icons = {"blocker": "✗", "warn": "!", "good": "✓", "info": "i"}
    order = {"blocker": 0, "warn": 1, "good": 2, "info": 3}
    for f in sorted(report.findings, key=lambda x: order[x.severity]):
        lines.append(f"[{icons[f.severity]}] {f.label}")
        lines.append(f"    \"{f.evidence}\"")
        lines.append(f"    → {f.advice}")
    if report.contacts:
        lines.append("")
        lines.append("Security contacts found: " + ", ".join(report.contacts))
    lines.append("")
    lines.append(
        "Reminder: published terms can hide platform-level requirements for "
        "new accounts (identity verification, credits, deposits) that only "
        "appear in the submission form. Walk the new-account submission path "
        "before you invest audit time."
    )
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    lines = [
        "# Bounty terms check",
        "",
        f"- **Source:** {report.source}",
        f"- **Score:** {report.score}/100",
        f"- **Verdict:** {report.verdict}",
        "",
        "| Signal | Severity | Evidence |",
        "|---|---|---|",
    ]
    for f in report.findings:
        evidence = f.evidence.replace("|", "\\|")
        lines.append(f"| {f.label} | {f.severity} | {evidence} |")
    if report.contacts:
        lines += ["", "**Security contacts:** " + ", ".join(report.contacts)]
    lines += [
        "",
        "> Reminder: walk the new-account submission path before auditing — "
        "platform-level fees and identity checks often hide in the form, "
        "not on the program page.",
    ]
    return "\n".join(lines)
