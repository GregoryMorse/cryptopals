"""Propose full arithmetic decisions from the pinned integer-matrix receipt.

This generator is untrusted. Only a completed kernel check can establish
that its proposed complete schedule passes the formal checker.
"""

import hashlib
import json
import sys
import time

from _common import ROOT, entrypoint


def main() -> None:
    root = ROOT
    sys.path.insert(0, str(root))
    from Python.Set8.lattice import gram_schmidt, nearest_integer
    from Python.Set8.rational import Rational

    work = root / "outputs/research/mathematics"
    work.mkdir(parents=True, exist_ok=True)
    receipt_file = root / "docs/benchmarks/lll62-trace.json"
    receipt = json.loads(receipt_file.read_text())
    basis = [[int(value) for value in row] for row in receipt["basis"]]
    _, mu, norms = gram_schmidt(basis, manual=True)
    index, size = 1, len(basis)
    records, sparse = [], []
    delta = Rational(99, 100)
    start = time.monotonic()
    while index < size:
        choices = []
        for previous in range(index - 1, -1, -1):
            multiple = nearest_integer(mu[index][previous])
            choices.append([previous, multiple])
            if multiple:
                basis[index] = [
                    left - multiple * right
                    for left, right in zip(basis[index], basis[previous], strict=True)
                ]
                for column in range(previous):
                    mu[index][column] -= multiple * mu[previous][column]
                mu[index][previous] -= multiple
                sparse.append(["R", index, previous, str(multiple)])
        exchanged = (
            norms[index]
            < (delta - mu[index][index - 1] * mu[index][index - 1]) * norms[index - 1]
        )
        records.append([index, choices, exchanged])
        if exchanged:
            old_mu = mu[index][index - 1]
            combined = norms[index] + old_mu * old_mu * norms[index - 1]
            basis[index], basis[index - 1] = basis[index - 1], basis[index]
            for column in range(index - 1):
                mu[index][column], mu[index - 1][column] = (
                    mu[index - 1][column],
                    mu[index][column],
                )
            new_mu = old_mu * norms[index - 1] / combined
            norms[index] = norms[index] * norms[index - 1] / combined
            norms[index - 1] = combined
            mu[index][index - 1] = new_mu
            for row in range(index + 1, size):
                old_upper = mu[row][index]
                mu[row][index] = mu[row][index - 1] - old_mu * old_upper
                mu[row][index - 1] = old_upper + new_mu * mu[row][index]
            sparse.append(["S", index, 0, "0"])
            index = max(index - 1, 1)
        else:
            index += 1
    assert sparse == receipt["steps"]
    assert [[str(value) for value in row] for row in basis] == receipt["reduced"]
    report = {
        "status": "proposed-not-kernel-certified",
        "receiptSha256": hashlib.sha256(receipt_file.read_bytes()).hexdigest(),
        "rounds": len(records),
        "decisions": sum(len(item[1]) for item in records),
        "zeroDecisions": sum(
            multiple == 0 for _, choices, _ in records for _, multiple in choices
        ),
        "swaps": sum(item[2] for item in records),
        "sparseInstructions": len(sparse),
        "seconds": round(time.monotonic() - start, 3),
        "records": records,
    }
    (work / "proposed-lll-decisions.json").write_text(json.dumps(report))
    lines = [
        "import ConcreteLll62DecisionTrace",
        "",
        "set_option maxRecDepth 100000",
        "set_option maxHeartbeats 0",
        "",
        "namespace Cryptopals.ProposedLllDecisionCertificate62",
        "def proposed : List (LllIterationTrace62.Round 22) := [",
    ]
    for offset, (row, choices, exchanged) in enumerate(records):
        encoded = ", ".join(
            f"({previous}, ({multiple}))" for previous, multiple in choices
        )
        comma = "," if offset + 1 < len(records) else ""
        lines.append(
            f"  \u27e8{row}, [{encoded}], {str(exchanged).lower()}\u27e9{comma}"
        )
    lines += [
        "]",
        "",
        (
            "theorem certified : "
            "ConcreteLll62DecisionTrace.matchesReceipt proposed = true := by"
        ),
        "  decide +kernel",
        "",
        "end Cryptopals.ProposedLllDecisionCertificate62",
        "",
    ]
    (work / "ProposedLllDecisionCertificate62.lean").write_text(
        "\n".join(lines), encoding="utf-8"
    )
    print(json.dumps({key: value for key, value in report.items() if key != "records"}))


if __name__ == "__main__":
    entrypoint(main)
