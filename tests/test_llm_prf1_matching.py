"""Regression tests for deterministic, one-to-one LLM metric matching."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from llm.evaluation.metrics import (
    calculate_extraction_metrics,
    calculate_patch_metrics,
    calculate_prf1,
)


@pytest.mark.parametrize("seed", range(8))
def test_relaxed_matching_is_independent_of_hash_seed(seed):
    # A flexible prediction may match either reference. The other prediction
    # only matches one; consuming that reference first must not lose a match.
    code = """
from llm.evaluation.metrics import calculate_prf1
result = calculate_prf1({"alpha beta", "alpha"}, {"alpha", "beta"})
assert result == {
    "precision": 1.0, "recall": 1.0, "f1": 1.0, "tp": 2, "fp": 0, "fn": 0
}, result
"""
    completed = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONHASHSEED": str(seed)},
        cwd=Path(__file__).resolve().parents[1],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


@pytest.mark.parametrize(
    ("predicted", "ground_truth", "expected_tp", "expected_fp", "expected_fn"),
    [
        ({"alpha beta", "beta gamma", "alpha"}, {"alpha", "beta", "gamma"}, 3, 0, 0),
        ({"alpha beta", "alpha"}, {"alpha"}, 1, 1, 0),
        ({"alpha beta"}, {"alpha", "beta"}, 1, 0, 1),
        ({" ALPHA ", "alpha"}, {"alpha"}, 1, 0, 0),
        ({"a"}, {"alpha"}, 0, 1, 1),
        ({"alpha cedar"}, {"beta cedar"}, 1, 0, 0),
        ({"alpha"}, {"beta"}, 0, 1, 1),
        ({"alpha"}, set(), 0, 1, 0),
        (set(), {"alpha"}, 0, 0, 1),
    ],
)
def test_relaxed_matching_preserves_one_to_one_counts(
    predicted, ground_truth, expected_tp, expected_fp, expected_fn
):
    result = calculate_prf1(predicted, ground_truth)
    assert (result["tp"], result["fp"], result["fn"]) == (
        expected_tp, expected_fp, expected_fn
    )


def test_strict_matching_is_exact_after_normalization():
    assert calculate_prf1({" ALPHA ", "alpha beta"}, {"alpha", "beta"}, relaxed=False) == {
        "precision": 0.5, "recall": 0.5, "f1": 0.5, "tp": 1, "fp": 1, "fn": 1
    }


def test_empty_sets_remain_perfect():
    assert calculate_prf1(set(), set()) == {
        "precision": 1.0, "recall": 1.0, "f1": 1.0, "tp": 0, "fp": 0, "fn": 0
    }


def test_extraction_macro_f1_uses_maximum_matching():
    result = calculate_extraction_metrics(
        {"malware_families": ["alpha beta", "alpha"]},
        {"malware_families": ["alpha", "beta"]},
    )
    assert result["malware"]["tp"] == 2
    assert result["macro_f1"] == 1.0


def test_patch_metrics_uses_maximum_matching():
    result = calculate_patch_metrics(
        {"remediation_workarounds": ["alpha beta", "alpha"]},
        {"remediation_workarounds": ["alpha", "beta"]},
    )
    assert result["remediation_workarounds"]["tp"] == 2
    assert result["composite_precision"] == 1.0
