"""Remote parallelism must preserve the proof and its compiler configuration."""

import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from prepare_rc4_host_remote import parallel_configuration  # noqa: E402


def test_only_numerical_certificate_ordering_is_relaxed():
    source = '''name = "example"
defaultTargets = ["Result"]
[[lean_lib]]
name = "RC4L1Z16Chunk10"
roots = []
globs = ["RC4L1Z16Chunk10"]
weakLeanArgs = ["-M", "2048"]
needs = ["RC4L1Z16Chunk00", "RequiredArithmetic", "RequiredAudit"]
[[lean_lib]]
name = "Result"
needs = ["RequiredAudit"]
'''
    output, removed = parallel_configuration(source)
    expected = tomllib.loads(source)
    expected["lean_lib"][0]["needs"] = ["RequiredArithmetic", "RequiredAudit"]
    assert tomllib.loads(output) == expected
    assert removed == {"RC4L1Z16Chunk10": ["RC4L1Z16Chunk00"]}


def test_l2_boundary_audit_remains_an_explicit_closure_target():
    source = '''name = "example"
defaultTargets = ["Result"]
[[lean_lib]]
name = "RC4L2Z32Chunk00"
needs = ["AuditSet7RC4L2Z16"]
[[lean_lib]]
name = "AuditSet7RC4L2Z16"
'''
    output, removed = parallel_configuration(source)
    assert removed == {"RC4L2Z32Chunk00": ["AuditSet7RC4L2Z16"]}
    entries = tomllib.loads(output)["lean_lib"]
    assert entries[0]["needs"] == []
    assert entries[1]["name"] == "AuditSet7RC4L2Z16"
