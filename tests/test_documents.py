"""The README, the report and the pages quote the saved results. Checked here: everything that comes out the same in every
run. Measured times don't, so a new full run may differ from the times in REPORT.md."""
import json
import re
from pathlib import Path

import pytest

from tools import report

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not (ROOT / "results/sizes.json").exists() or not (ROOT / "README.md").exists(), reason="there is no saved full run yet")


@pytest.fixture(scope="module")
def saved():
    return report.Results(ROOT / "results")


@pytest.mark.parametrize("name", ["README.md", "REPORT.md"])
def test_the_documents_quote_the_saved_run(saved, name):
    text = (ROOT / name).read_text(encoding="utf-8")
    daily, weekly = (f"{saved.share[(u, 'hourly', False)]:.0f} of 100 visits" for u in ("every day", "every week"))
    facts = [report.number(saved.small["sum"]), report.number(saved.ordinary["sum"]), f"All {len(saved.attacks)} attacks were refused by the client or the co-signers", daily]
    if name == "REPORT.md":
        facts += [report.number(saved.large["sum"]), report.number(saved.small["sent"]), report.number(saved.ordinary["sent"]), report.number(saved.sizes["landmark_update"]["hash_bytes"])]
        facts += [f"| {report.number(t['entries'])} | {t['whole']['proof_max']} | {report.number(t['whole']['small']['sum'])} |" for t in saved.sizes["trees"]]
        facts += [f"| {a['title']} | {a['victim']} |" for a in saved.attacks]
        facts += [f"| {report.shown(a['share'])}% | {report.shown(b['share'])}% |" for a, b in zip(saved.simulate["rows"][::2], saved.simulate["rows"][1::2])]
    assert [f for f in facts if f not in text] == []


def test_the_project_card_and_the_pages_are_built_from_the_saved_run(saved):
    card = json.loads((ROOT / "project.json").read_text(encoding="utf-8"))
    made = report.project(saved)
    assert {k: v for k, v in card.items() if k != "tests"} == {k: v for k, v in made.items() if k != "tests"}
    assert len(card["tagline"]) <= 120 and len(card["steps"]) <= 7 and len(card["headline"]) == 3 and 2 <= len(card["limits"]) <= 4
    assert report.story_page(saved) == (ROOT / "story.html").read_text(encoding="utf-8")


def test_every_link_to_a_file_works():
    for name in ("README.md", "REPORT.md"):
        for target in re.findall(r"\]\(([^)#]+)[^)]*\)", (ROOT / name).read_text(encoding="utf-8")):
            assert target.startswith("https://") or (ROOT / target).exists(), f"{name} links to {target}"


def test_the_pages_load_nothing_from_outside():
    for name in ("results.html", "story.html"):
        page = (ROOT / name).read_text(encoding="utf-8")
        assert not re.search(r"""<(?:script|img|link|iframe)[^>]+(?:src|href)=["']?(?:https?:)?//""", page) and "@import" not in page
