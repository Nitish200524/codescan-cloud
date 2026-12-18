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
