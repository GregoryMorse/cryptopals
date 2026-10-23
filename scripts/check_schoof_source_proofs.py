"""Check focused Schoof/SEA source gates and their foundational axioms.

Includes the four published counter-result theorems. It does not replace
the full repository coverage audit or separate numerical per-prime replay.
It requires current Lake artifacts, and never launches
a parallel stale-dependency rebuild.
Use --refresh to update stale targets serially before the audit.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
import tomllib
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from build_lean_serial import build_frontiers, invoke, lake_path
from check_proofs import ALLOWED_AXIOMS, DEPENDENCIES

# The combined geometry/report import load exceeds 2048 MiB. The memo core
# retains its separate 2048 MiB library limit; the composed source reports
# were checked at 3072 MiB after an actual memory-limit exit at 2048 MiB.
DEFAULT_MEMORY_MIB = 3072

AUDITS = (
    "AuditSet8SchoofIntegerProjective",
    "AuditSet8SchoofSplitExtension",
    "AuditSet8SchoofSourceSelection",
    "AuditSet8SchoofPreparedSource",
    "AuditSet8SchoofStatefulSource",
    "AuditSet8SchoofOddSource",
    "AuditSet8SchoofQueryBudget",
    "AuditSet8SchoofSourceGeometry",
    "AuditSet8SchoofDivisionSource",
    "AuditSet8SchoofSourceCRT",
    "AuditSet8SchoofDivisionRoots",
    "AuditSet8SchoofRawAttempt",
    "AuditSet8SchoofTraceReduction",
    "AuditSet8SchoofFrobeniusTransport",
    "AuditSet8SchoofGeneralMath",
    "AuditSet8SchoofGeneralSource",
    "AuditSet8SchoofAutomaticSource",
    "AuditSchoofDivisionMemo",
    "AuditSchoofMemoizedResidue59",
    "AuditSchoofCountReport59",
    "AuditSchoofPublishedBudget59",
    "AuditSet8SchoofPublishedSource",
    "AuditSet8SEAElkiesEigenvalue",
    "AuditSet8SEAElkiesKernel",
    "AuditSet8SEAAtkinCompanion",
    "AuditSet8SEAAtkinMatching",
    "AuditSet8SEAOrdinaryTrace",
    "AuditSet8SchoofPublishedPrefix",
    "AuditSet8SEAAtkinProjective",
    "AuditSet8SEAAtkinOrder",
    "AuditSet8SEAAtkinFactorDegree",
    "AuditTauCetiSEAGeometry",
    "AuditSet8SEAOrdinaryGeometry",
    "AuditSet8SEAElkiesQuotient",
    "AuditSet8SEAEtaNewton",
    "AuditSet8SEAEtaPhase",
    "AuditSet8SEAElkiesCyclicKernel",
    "AuditSEACyclicKernelFrobenius59",
    "AuditSEARationalKernelQuotient59",
    "AuditSEACyclicQuotientDescent59",
    "AuditSEAEtaActualDiscriminant59",
    "AuditSEAComplexLatticeDistribution59",
    "AuditSEAComplexIndexedDistribution59",
    "AuditSEAVeluCyclicFullSums59",
    "AuditSEAComplexActualVelu59",
    "AuditSEAEtaLogDerivative59",
    "AuditSEAEtaTargetAlgebra59",
    "AuditSEAEtaPartialCalculus59",
    "AuditSEAEtaModularDerivatives59",
    "AuditSEAEtaGeneratedRelation59",
    "AuditSEAEtaActualFourthTarget59",
    "AuditSEAEtaImplicitSource59",
    "AuditSEAEtaSparsePartials59",
    "AuditSEAEtaReciprocalRoot59",
    "AuditSEAEtaActualSixthTarget59",
    "AuditSEAEtaCurveTarget59",
    "AuditSEAComplexOrderedG2Sum59",
    "AuditSEAComplexOrderedP59",
    "AuditSEAComplexResidueEquiv59",
    "AuditSEAComplexWeightTwoDistribution59",
    "AuditSEAComplexKernelRepresentatives59",
    "AuditSEAComplexKernelCoordinateSum59",
    "AuditSEAEtaCoefficientNaturality59",
    "AuditSEAEtaIntegralTrace59",
    "AuditSEAEtaUniversalNewton59",
    "AuditSEAEtaPolynomialNewtonLoop59",
    "AuditSEAEtaTraceSeriesIdentity59",
    "AuditSEAEtaWeightedPolynomial59",
    "AuditSEAEtaWeightedSource59",
    "AuditSEAEtaCuspSeparation59",
    "AuditSEAEtaAlgebraicTransfer59",
    "AuditSEAEtaLocalizedNorm59",
    "AuditSEAEtaCanonicalModel59",
    "AuditSEAEtaRationalExpression59",
    "AuditSEAElkiesRationalKernel59",
    "AuditSEAElkiesRationalGuards59",
    "AuditSEAEtaBivariateNorm59",
    "AuditSEAEtaGuardedTransfer59",
    "AuditSEAEtaRationalPolynomial59",
    "AuditSEAElkiesProposalProgram59",
    "AuditSEAFieldVeluLaurentResidual59",
    "AuditSEAFieldVeluRegularJacobian59",
    "AuditSEAFieldVeluResidualOrder59",
    "AuditSEAFieldVeluEvenOde59",
    "AuditSEAFieldKernelRecovery59",
    "AuditSEAFieldKernelLog59",
    "AuditSEAFieldHostOde59",
    "AuditSEAFieldKernelResidual59",
    "AuditSEAFieldVeluError59",
    "AuditSEAFieldVeluKernelCells59",
    "AuditSEAFieldKernelPrefix59",
    "AuditSEAFieldActualKernelRecovery59",
    "AuditSEAFieldHostKernel59",
    "AuditSEAScaledCurvePoints59",
    "AuditSEACanonicalCurveTransport59",
    "AuditSEAVeluScaleCovariance59",
    "AuditSEACanonicalKernelRecovery59",
    "AuditSEAComplexCanonicalRecovery59",
    "AuditSEAEtaConditionalTransfer59",
    "AuditSEAEtaZeroDifference59",
    "AuditSEAElkiesProposalScale59",
    "AuditSEAEtaLiteralProposal59",
    "AuditSEACanonicalLiteralKernel59",
    "AuditSEAWeierstrassConvolution59",
    "AuditSEAElkiesProposalGuards59",
    "AuditSEAElkiesGuardScale59",
    "AuditSEAEtaStageIdentification59",
    "AuditSEAElkiesCoefficientMap59",
    "AuditSEACanonicalAcceptedKernel59",
    "AuditSEACompiledCanonicalKernel59",
    "AuditSEAExpressionPolynomial59",
    "AuditSEAUniversalKernelRemainder59",
    "AuditSEACompiledDivisionTransfer59",
    "AuditSEAScalarCoordinates59",
    "AuditSEAUniversalKernelClosure59",
    "AuditSEACyclicClosureIdentity59",
    "AuditSEACompiledSourceCurve59",
    "AuditSEACompiledClosureTransfer59",
    "AuditSEACompiledCyclicKernel59",
    "AuditSEAEtaExpressionNaturality59",
    "AuditSEACompiledKernelNaturality59",
    "AuditSEACompiledRecoveryAcceptance59",
    "AuditSEAComputedSubgroupFrobenius59",
    "AuditSEAAcceptedRationalKernel59",
    "AuditSEAUnscaledKernel59",
    "AuditSEAAcceptedOriginalKernel59",
    "AuditSEASeriesScale59",
    "AuditSEAHostArrayScale59",
    "AuditSEAHostKernelScale59",
    "AuditSEANativeKernelScale59",
    "AuditSEAProposalAcceptance59",
    "AuditSEANativeCanonicalAcceptance59",
    "AuditSEADirectOriginalKernel59",
    "AuditSEAOriginalAcceptedSource59",
    "AuditSEAInitialKernelGuards59",
    "AuditSEAInitialSourceChecks59",
    "AuditSEAFastNativeCount59",
    "AuditSEAFastObservation59",
    "AuditSEAControllerObservations59",
    "AuditSEAControllerRefinement59",
    "AuditSEAFastCount59",
    "AuditSEAFastReliability59",
    "AuditSEAControllerCompositeInverse59",
    "AuditSEAControllerPrimePartition59",
    "AuditSEAControllerSingletonState59",
    "AuditSEAControllerCompleteMatching59",
    "AuditSEAControllerResolve59",
    "AuditSEAFieldCheckedReturn59",
    "AuditSEASelectedEtaRoots59",
    "AuditSEARegularSourceReturn59",
    "AuditSEARegularRootLoop59",
    "AuditSEAEtaRegularZeroFourth59",
    "AuditSEARegularZeroTarget59",
    "AuditSEARegularOriginalKernel59",
    "AuditSEARegularRetry59",
    "AuditSEAEtaRationalDirection59",
    "AuditSEAEtaRegularProgram59",
    "AuditSEAEtaRegularProgramAnalytic59",
    "AuditSEARegularCompiledKernel59",
    "AuditSEARegularKernelTransfer59",
    "AuditSEARegularRecoveryAcceptance59",
    "AuditSEARegularCyclicKernel59",
    "AuditSEARegularDiscriminant59",
    "AuditSEAEtaRegularFourth59",
    "AuditSEAEtaRegularFourthAnalytic59",
    "AuditSEAFieldJet59",
    "AuditSEAFieldJetAnalytic59",
    "AuditSEAEtaCanonicalConnection59",
    "AuditSEAEtaTargetFourthDerivative59",
    "AuditSEAEtaCanonicalRegularTarget59",
    "AuditSEAUnitCheckedExpression59",
    "AuditSEAQuotientDomain59",
    "AuditSEAQuotientNormDomain59",
    "AuditSEAUnitGuardedAtkin59",
    "AuditSEATonelliStep59",
    "AuditSEATonelliLoop59",
    "AuditSEATonelliSource59",
    "AuditSEATonelliParameters59",
    "AuditSEAManualSquareRoot59",
    "AuditSEAZeroTargetSigns59",
    "AuditSEAEtaGeneratedPolynomial59",
    "AuditSEAEtaRootSelection59",
    "AuditSEAEtaIntegerFieldBridge59",
    "AuditSEAEtaIntegerExtraction59",
    "AuditSEAEtaIntegerPolynomial59",
    "AuditSEAEtaGeneratedRows59",
    "AuditSEAGeneratedAtkinTrace59",
    "AuditSEAEtaClearedPowerSums59",
    "AuditSEAEtaClearedNewton59",
    "AuditSEAEtaNewtonReweight59",
    "AuditSEAEtaIntegerSource59",
    "AuditSEACyclotomicNorm59",
    "AuditSEAEtaPhaseSeries59",
    "AuditSEANormCoefficientAlgebra59",
    "AuditSEAEtaIntegralNorm59",
    "AuditSEAEtaPhaseRotation59",
    "AuditSEAEtaNormSupport59",
    "AuditSEAEtaIntegerNormalization59",
    "AuditSEAAtkinTraceSign59",
    "AuditSEAOriginalAtkinTrace59",
    "AuditSEAActualFiberLabels59",
    "AuditSEAActualEtaFrobenius59",
    "AuditSEAActualEtaSourceAtkin59",
    "AuditSEASplitFiber59",
    "AuditSEAAcceptedFiberParametrization59",
    "AuditSEACyclicKernelProduct59",
    "AuditSEAComplexKernelProduct59",
    "AuditSEAGuardedKernelPolynomial59",
    "AuditSEAKernelResultant59",
    "AuditSEACanonicalDivisionFraction59",
    "AuditSEACompiledKernelProduct59",
    "AuditSEACompiledNormSpecialization59",
    "AuditSEAAnalyticKernelNorm59",
    "AuditSEAKernelProductSaturation59",
    "AuditSEAAllAcceptedKernelProduct59",
    "AuditSEATorsionKernelBijection59",
    "AuditSEAAllAcceptedKernelBijection59",
    "AuditSEACheckedRetryBudget59",
    "AuditSEAReconstructedBounded59",
    "AuditSEAReconstructedRetry59",
    "AuditSEAOrderedFailure59",
    "AuditSEAQuotientZeroReflection59",
    "AuditSEASignedKernelNormalForm59",
    "AuditSEAVisitedKernelZero59",
    "AuditSEACompletedScan59",
    "AuditSEACheckedNoFailure59",
    "AuditSEACheckedLeafEigenvalue59",
    "AuditSEACheckedRetryCompletion59",
    "AuditSEAReconstructedCompletion59",
    "AuditSEAElkiesDescendedSource59",
    "AuditSet8SEAElkiesKernelIdentification",
    "AuditSet8SEAElkiesNormalizedQuotient",
    "AuditSet8SEAElkiesSignedKernel",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--memory-mib",
        type=int,
        default=DEFAULT_MEMORY_MIB,
        help=(
            "combined-audit compiler limit; serial rebuilds retain each "
            "Lake target's configured limit"
        ),
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="refresh stale focused Lake targets with one compiler at a time",
    )
    options = parser.parse_args()
    memory = options.memory_mib
    if memory <= 0:
        parser.error("--memory-mib must be positive")
    lean = ROOT / "lean"
    lake = lake_path(None)
    print(f"CHECK Lake freshness for {len(AUDITS)} focused audit targets", flush=True)
    if options.refresh:
        config = tomllib.loads((lean / "lakefile.toml").read_text(encoding="utf-8"))
        registered = {entry["name"] for entry in config["lean_lib"]}
        build_frontiers(lake, list(AUDITS), registered)
    else:
        current = invoke(lake, list(AUDITS), check_only=True)
        if current.returncode:
            raise RuntimeError(
                "Focused artifacts are stale. Run: "
                "python scripts/check_schoof_source_proofs.py --refresh\n"
                + (current.stdout + current.stderr)[-2000:]
            )

    expected, imports, arts = [], [], {}
    for name in AUDITS:
        source = (lean / f"{name}.lean").read_text(encoding="utf-8")
        expected.extend(re.findall(r"^#print axioms (\S+)$", source, re.MULTILINE))
        imports.extend(re.findall(r"^import (\S+)$", source, re.MULTILINE))
        setup = json.loads(
            (lean / ".lake/build/ir" / f"{name}.setup.json").read_text(encoding="utf-8")
        )
        arts.update(setup["importArts"])
    expected.extend(
        re.findall(
            r"^#print axioms (Cryptopals\.SchoofSplitTermination\.\S+)$",
            (lean / "AuditSet8.lean").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    if not expected or len(expected) != len(set(expected)):
        raise RuntimeError("The focused audit must list each declaration exactly once")

    output = ROOT / "outputs/benchmarks"
    output.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["LEAN_PATH"] = os.pathsep.join(
        str(path)
        for path in (
            lean / ".lake/build/lib/lean",
            *(lean / ".lake/packages").glob("*/.lake/build/lib/lean"),
        )
    )
    compiler = Path(lake).with_name("lean.exe" if os.name == "nt" else "lean")
    print(
        f"AUDIT {len(expected)} exact theorem dependencies at -M{memory}",
        flush=True,
    )
    with tempfile.TemporaryDirectory(
        prefix="schoof-source-audit-", dir=output
    ) as temporary:
        folder = Path(temporary)
        module = "FocusedSchoofSourceAudit"
        source_path = folder / f"{module}.lean"
        source_path.write_text(
            "".join(f"import {name}\n" for name in dict.fromkeys(imports))
            + "\n"
            + "".join(f"#print axioms {name}\n" for name in expected),
            encoding="utf-8",
        )
        setup.update(name=module, importArts=arts)
        setup_path = folder / f"{module}.setup.json"
        setup_path.write_text(json.dumps(setup), encoding="utf-8")
        result = subprocess.run(
            [
                str(compiler),
                "-M",
                str(memory),
                str(source_path),
                "--setup",
                str(setup_path),
            ],
            cwd=lean,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-8000:])
        found = DEPENDENCIES.findall(result.stdout)
        if [name for name, _ in found] != expected:
            raise RuntimeError("Missing or unexpected focused axiom audit output")
        for name, dependencies in found:
            used = {value.strip() for value in dependencies.split(",") if value.strip()}
            if unexpected := used - ALLOWED_AXIOMS:
                raise RuntimeError(
                    f"{name} uses unapproved axioms: {sorted(unexpected)}"
                )

    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "toolchain": (lean / "lean-toolchain").read_text(encoding="utf-8").strip(),
        "theorems": len(found),
        "lakeFreshnessChecked": True,
        "memoryCapMiB": memory,
        "allowedAxioms": sorted(ALLOWED_AXIOMS),
        "passed": True,
        "auditFiles": [f"{name}.lean" for name in AUDITS],
        "additionalNamespace": "Cryptopals.SchoofSplitTermination",
        "auditSourceSha256": {
            f"lean/{name}.lean": sha256(
                (lean / f"{name}.lean").read_bytes()
            ).hexdigest()
            for name in AUDITS
        },
        "directImportSourceSha256": {
            f"lean/{name}.lean": sha256(
                (lean / f"{name}.lean").read_bytes()
            ).hexdigest()
            for name in dict.fromkeys(imports)
            if (lean / f"{name}.lean").is_file()
        },
        "scope": (
            "Focused Schoof/SEA theory and source models, including four "
            "published counter-result theorems; not a full repository audit, "
            "literal mutable-host/bit-cost proof, "
            "or separate numerical per-prime replay"
        ),
    }
    for folder in (output, ROOT / "docs" / "benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "schoof-source-audit.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(
        f"PASS: {len(found)} focused theorem dependencies; "
        f"standard foundational axioms only; -M{memory}"
    )


if __name__ == "__main__":
    entrypoint(main)
