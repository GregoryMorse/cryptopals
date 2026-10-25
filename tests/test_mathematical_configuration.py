"""The mathematical audit must preserve exact library ownership and caps."""

import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_mathematical_proofs import mathematics_configuration  # noqa: E402

SOURCE = '''name = "mathematics"
defaultTargets = ["Other"]

[[lean_lib]]
name = "Root"
moreLeanArgs = ["-M", "4096"]
needs = ["Tau.Exact"]

[[lean_lib]]
name = "Tau.Exact"
roots = []
globs = ["Tau.Exact"]
weakLeanArgs = ["-M", "2048"]

[[lean_lib]]
name = "Other"
'''


def test_exact_nested_owner_preserves_original_caps_and_dependencies():
    original = tomllib.loads(SOURCE)
    selected = tomllib.loads(
        mathematics_configuration(SOURCE, ["Tau.Exact", "Root"], ["Root"])
    )
    assert selected["lean_lib"] == original["lean_lib"][:2]
    assert selected["defaultTargets"] == ["Root"]
    assert selected["name"] == original["name"]


def test_broad_namespace_glob_cannot_replace_the_pinned_module_owner():
    broad = SOURCE.replace('globs = ["Tau.Exact"]', 'globs = ["Tau.+"]')
    with pytest.raises(AssertionError, match="exact nested-module ownership"):
        mathematics_configuration(broad, ["Tau.Exact", "Root"], ["Root"])


def test_omitted_explicit_dependency_prevents_a_focused_configuration():
    with pytest.raises(AssertionError):
        mathematics_configuration(SOURCE, ["Root"], ["Root"])
