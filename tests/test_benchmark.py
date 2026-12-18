"""Guards the labelled corpus: a rule change that loses a case or adds a false positive fails here."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "benchmark"))
from eval import evaluate, pr  # noqa: E402


def check(folder):
    per, totals, detail = evaluate(folder=folder)
    assert not detail["missed"], f"missed: {detail['missed']}"
    assert not detail["extra"], f"false positives: {detail['extra']}"
    return per, totals


def test_regression_corpus_is_clean():
    per, totals = check("cases")
    assert totals["tp"] >= 110
    assert set(per) == {"python", "javascript", "java", "go", "php", "ruby", "csharp", "c"}


def test_heldout_set_stays_clean():
    per, totals = check("holdout")
    p, r = pr(totals)
    assert p == 1.0 and r == 1.0


def test_user_reported_samples_are_all_found():
    """Ten textbook samples a user reported as slipping through (first run: only 4 of 10 were fully found)."""
    per, totals = check("reported")
    assert totals["tp"] == 14


def test_variants_of_the_reported_classes():
    """Same bug classes in other frameworks/languages, written after the fixes; includes safe twins that must stay quiet."""
    per, totals = check("variants")
    assert totals["tp"] == 25
