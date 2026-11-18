"""Check the committed F17 evidence and reconstruct exact archived text bytes."""

from __future__ import annotations

import io
import json
import re
import subprocess
from hashlib import sha256
from pathlib import PurePosixPath

from _common import ROOT
from check_proof_coverage import ALLOWED_AXIOMS, reject_unproved_markers, without_comments


PLAN = "docs/benchmarks/mathematics-finish-rounds.json"
CONTROLLER = "outputs/research/mathematics/controller-wip.json"
RECEIPTS = tuple(
    f"docs/benchmarks/{name}.json"
    for name in (
        "lll-quality-slack62-proofs",
        "lll-quality-sharp62-proofs",
        "lll-source-quality62-proofs",
        "lll-quality-lake-build",
        "lll-host-quality",
        "lll-iteration-accounting62-proofs",
        "lll-compact-trace62-proofs",
        "lll-compact-trace-work62-proofs",
    )
)
TEXT_SUFFIXES = frozenset({".cs", ".json", ".lean", ".log", ".md", ".py", ".toml", ".txt"})


def git(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", *args], cwd=ROOT, input=data, capture_output=True, check=True
    ).stdout


def read_blobs(commit: str, paths, protected=frozenset()) -> dict[str, bytes]:
    paths = sorted(set(paths))
    for path in paths:
        if (
            path in protected
            or not re.fullmatch(r"[A-Za-z0-9._/-]+", path)
            or path.startswith("/")
            or ".." in PurePosixPath(path).parts
        ):
            raise ValueError(f"Invalid proof evidence path: {path}")
    queries = "".join(f"{commit}:{path}\n" for path in paths).encode("ascii")
    stream = io.BytesIO(git("cat-file", "--batch", data=queries))
    blobs = {}
    for path in paths:
        header = stream.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            raise ValueError(f"Missing committed proof evidence: {path}")
        blobs[path] = stream.read(int(header[2]))
        if stream.read(1) != b"\n":
            raise ValueError(f"Incomplete Git blob: {path}")
    return blobs


def archived_bytes(path: str, blob: bytes, expected: str) -> bytes:
    if sha256(blob).hexdigest() == expected:
        return blob
    if (
        (PurePosixPath(path).suffix in TEXT_SUFFIXES or path == "lean/lean-toolchain")
        and b"\n" in blob
        and b"\r" not in blob
    ):
        blob.decode("utf-8")
        reconstructed = blob.replace(b"\n", b"\r\n")
        if sha256(reconstructed).hexdigest() == expected:
            return reconstructed
    raise ValueError(f"Archived SHA-256 mismatch: {path}")


def theorem_axioms(receipt: dict) -> dict[str, tuple[str, ...]]:
    if "axiomGroups" in receipt:
        entries = [
            (name, group["axioms"])
            for group in receipt["axiomGroups"]
            for name in group["theoremNames"]
        ]
    else:
        entries = list(receipt.get("axiomDependencies", {}).items())
    result = {name: tuple(sorted(axioms)) for name, axioms in entries}
    if len(result) != len(entries) or len(result) != receipt.get("checkedExactNames", 0):
        raise ValueError("Inconsistent theorem count in the receipt")
    names = receipt.get("theoremNames", list(result))
    if len(names) != len(result) or set(names) != result.keys():
        raise ValueError("The theorem names differ from the axiom reports")
    for name, axioms in result.items():
        if not set(axioms) <= ALLOWED_AXIOMS:
            raise ValueError(f"Unexpected axioms for {name}: {axioms}")
    return result


def main() -> None:
    commit = git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
    roots = read_blobs(commit, (PLAN, CONTROLLER))
    plan = json.loads(roots[PLAN])
    protected_pins = json.loads(roots[CONTROLLER])["protectedSourceSha256"]
    protected = set(protected_pins)
    round62 = next(row for row in plan["rounds"] if row["id"] == "F17")
    anchored = dict(plan["reusedEvidenceSha256"])
    anchored.update({item["receipt"]: item["receiptSha256"] for item in round62["checkedPartialEvidence"]})

    pins = {path: anchored[path] for path in RECEIPTS}
    inventory: dict[str, tuple[str, ...]] = {}
    receipt_blobs = read_blobs(commit, RECEIPTS, protected)
    for path, blob in receipt_blobs.items():
        receipt = json.loads(archived_bytes(path, blob, pins[path]))
        if not receipt["passed"] or not receipt["pureMathematicsOnly"]:
            raise ValueError(f"Unexpected evidence scope: {path}")
        if receipt.get("reservedSourceSha256", protected_pins) != protected_pins:
            raise ValueError(f"Reserved source inventory differs: {path}")
        for name, axioms in theorem_axioms(receipt).items():
            if inventory.setdefault(name, axioms) != axioms:
                raise ValueError(f"Conflicting axiom reports for {name}")
        for key, value in receipt.items():
            if key.endswith("Sha256") and isinstance(value, dict) and key != "reservedSourceSha256":
                for member, expected in value.items():
                    if pins.setdefault(member, expected) != expected:
                        raise ValueError(f"Conflicting SHA-256 pins for {member}")
        if "checkerSha256" in receipt:
            checker = receipt["command"].split()[-1]
            if pins.setdefault(checker, receipt["checkerSha256"]) != receipt["checkerSha256"]:
                raise ValueError(f"Conflicting checker SHA-256 pins for {checker}")

    blobs = read_blobs(commit, pins, protected)
    reconstructed = 0
    for path, expected in pins.items():
        blob = blobs[path]
        original = archived_bytes(path, blob, expected)
        reconstructed += original != blob
        if path.startswith("lean/") and path.endswith(".lean"):
            reject_unproved_markers(path, without_comments(original.decode("utf-8")))
    print(json.dumps({
        "passed": True,
        "commit": commit,
        "evidenceFiles": len(pins),
        "crlfReconstructions": reconstructed,
        "distinctTheorems": len(inventory),
        "proofReceipts": len(RECEIPTS),
        "challenge62Accepted": 62 in plan["acceptedChallengeIds"],
        "freshKernelBuild": False,
    }))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        details = error.stderr.decode("utf-8", errors="replace").splitlines()
        raise SystemExit(details[0] if details else f"Git exited with status {error.returncode}")
