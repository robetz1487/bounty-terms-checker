import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bounty_terms_checker.checker import analyze  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_good_program_has_no_blockers():
    report = analyze((EXAMPLES / "good-program.txt").read_text())
    assert report.blockers == []
    assert report.score >= 70
    assert "security@example-protocol.xyz" in report.contacts


def test_trap_program_flags_fee_kyc_and_deposit():
    report = analyze((EXAMPLES / "trap-program.txt").read_text())
    keys = {f.key for f in report.blockers}
    assert "kyc" in keys
    assert "submission_fee" in keys or "credits_reputation" in keys
    assert "deposit" in keys
    assert report.verdict.startswith("CAUTION")


def test_closed_program_is_skip():
    report = analyze("This program is closed and no longer accepting reports.")
    assert report.verdict.startswith("SKIP")


def test_html_is_stripped():
    report = analyze("<html><body><p>Safe harbour applies.</p></body></html>")
    assert any(f.key == "safe_harbour" for f in report.findings)
