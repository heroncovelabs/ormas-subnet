"""Public support material does not invite operational identifier disclosure."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_SHAPED_JOB = re.compile(r"job_([0-9a-f]{12})")
INTERNAL_CARD_REFERENCE = re.compile(r"\bcard\s+[0-9a-f]{8}\b", re.IGNORECASE)


def test_public_issue_template_treats_capability_and_correlation_ids_as_sensitive() -> None:
    for name in ("bug_report.md", "miner_onboarding.md"):
        template = (ROOT / ".github" / "ISSUE_TEMPLATE" / name).read_text().lower()
        assert "lease ids" in template and "do not post" in template
        assert "fine to include" not in template
        assert "ops@ormas.ai" in template


def test_source_comments_use_visibly_synthetic_job_ids() -> None:
    offenders: list[str] = []
    for base in (ROOT / "ormas_subnet", ROOT / "neurons", ROOT / "tests"):
        for path in base.rglob("*.py"):
            for match in PRODUCTION_SHAPED_JOB.finditer(path.read_text()):
                value = match.group(1)
                if len(set(value)) != 1:
                    offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


# main: these runtime bytes are pinned by a served or draft catalog's compiler hash;
# their comments change only with the next compiler cut.
_CATALOG_PINNED = frozenset({
    "ormas_subnet/graded_verifier_runtime.py",
    "ormas_subnet/client_assets/outcomes_support_history/graded_verifier_runtime.52f474b5db845e58.py",
    "ormas_subnet/client_assets/outcomes_support_history/graded_verifier_runtime.5ab81d70cf2ee7b4.py",
    "ormas_subnet/client_assets/outcomes_support_history/graded_verifier_runtime.cd0f811494e2a455.py",
    "ormas_subnet/client_assets/outcomes_support_history/graded_verifier_runtime.847eb788e80fd5ba.py",
    "ormas_subnet/client_assets/outcomes_support_history/graded_verifier_runtime.324c8f8c5601c8d5.py",
})


def test_source_does_not_publish_internal_card_references() -> None:
    offenders: list[str] = []
    for base in (ROOT / "ormas_subnet", ROOT / "neurons", ROOT / "tests"):
        for path in base.rglob("*.py"):
            if str(path.relative_to(ROOT)) in _CATALOG_PINNED:
                continue
            if INTERNAL_CARD_REFERENCE.search(path.read_text()):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
