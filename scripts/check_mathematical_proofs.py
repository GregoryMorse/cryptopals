"""Build and audit the mathematics-only arithmetic, search and lattice endpoints."""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from _common import ROOT, entrypoint
from build_lean_serial import dependency_order, invoke, lake_path
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES

MODULES = (
    "SubgroupArithmetic57",
    "SubgroupCrt57",
    "GeneralizedCrtCorrectness",
    "BoundedSearchBudget",
    "CyclicCoordinateEnumeration",
    "SignedCongruenceEnumeration",
    "IntegerLatticeRowOperations",
    "FactoredGroupOrder",
    "FiniteAffineSelection",
    "FactoredPowerReconstruction",
    "ConcreteFactoredGroups61",
    "ConcreteFactoredReconstruction61",
    "ConcreteAffineSelection61",
    "SquarefreeSourceGroupSearch",
    "SquarefreeSourceReconstruction",
    "ConcreteSquarefreeReconstruction61",
    "LllArrayLattice62",
    "ConcreteLll62Lattice",
    "ManualIntegerSquareRoot",
    "ConcreteAffineCurveOrder61",
    "LllRationalNormalization62",
    "LllNearestInteger62",
    "LllGramSchmidtUpdates62",
    "LllProjectionLoop62",
    "LllBasisFullRank62",
    "ConcreteLll62FullRank",
    "LllOrthogonalProjection62",
    "LllGramSchmidtConstruction62",
    "LllGramSchmidtState62",
    "LllGramSchmidtGuard62",
    "ConcreteLll62GramSchmidt",
    "LllReductionState62",
    "LllSizeReduction62",
    "LllDescendingReduction62",
    "LllFinitePrefixSums62",
    "LllStateInitialization62",
    "LllSwapReconstruction62",
    "LllAdjacentSwap62",
    "LllStateReplay62",
    "LllIteration62",
    "LllReducedPrefix62",
    "ConcreteLll62ReductionState",
    "LllGramDeterminant62",
    "LllIntegerPotential62",
    "LllTermination62",
    "LllCompleteReduction62",
    "LllWorkBound62",
    "LllInputHeight62",
    "ConcreteLll62Termination",
    "LllNormIdentities62",
    "LllNormBounds62",
    "LllRowBounds62",
    "LllWeightGrowth62",
    "LllPartialReduction62",
    "LllIntermediateBounds62",
    "LllMagnitudeBits62",
    "LllExecutionBounds62",
    "ConcreteLll62MagnitudeBounds",
    "LllPrefixSpan62",
    "LllOrthogonalResidual62",
    "LllAdjugateProjection62",
    "LllDecompositionUnique62",
    "LllGramFractions62",
    "RationalCommonDenominator",
    "LllRationalDenominators62",
    "LllExecutionRationals62",
    "LllFreshChecker62",
    "ConcreteLll62RationalBounds",
    "LllRawPairBounds62",
    "LllNormalizationBounds62",
    "EuclideanWorkBound",
    "LllNormalizationWork62",
    "LllRoundingBounds62",
    "LllScalarWork62",
    "LllDotAccumulatorBounds62",
    "LllSourceArithmeticBounds62",
    "LllInitializationDotBounds62",
    "ConcreteLll62ArithmeticWork",
    "LllCanonicalArithmetic62",
    "LllDotWork62",
    "LllInitializationOperandBounds62",
    "LllProjectionWork62",
    "LllInitializationProjectionWork62",
    "LllReductionExpressionBounds62",
    "LllExpressionCallWork62",
    "LllReachedExpressionBounds62",
    "ConcreteLll62ExpressionWork",
    "LllInitializationFoldWork62",
    "LllConstructionCharges62",
    "LllInitializationCharges62",
    "LllUniformWorkUnits62",
    "LllDescendingWork62",
    "LllOuterWork62",
    "LllFinalBasisHeight62",
    "LllFreshCheckerWork62",
    "LllPolynomialWork62",
    "LllExpandedWorkPolynomial62",
    "ConcreteLll62PolynomialWork",
    "LllQualityNorms62",
    "LllQualityRows62",
    "LllIntegerCoordinates62",
    "LllVectorQuality62",
    "LllDeterminantQuality62",
    "LllIndependentCompetitors62",
    "LllSuccessiveMinima62",
    "LllPrimitiveExposure62",
    "LllExposureGapAudit62",
    "LllVolumePreservation62",
    "LllCompleteQuality62",
    "LllEuclideanMinima62",
    "ConcreteLll62Quality",
    "LllDescendingTrace62",
    "LllIterationTrace62",
    "LllTraceVerification62",
    "LllComputedTrace62",
    "LllTraceArrayBridge62",
    "ConcreteLll62DirectionObstruction",
    "LllTraceControls62",
    "ConcreteLll62DecisionTrace",
    "LllDecisionTables62",
    "LllTableSegments62",
    "SEAEtaParameterBounds",
    "SEAEtaParameterWork",
    "SEAEtaQuotientBounds",
    "SEAEtaQuotientWork",
    "SEASeriesSequentialWork",
    "SEASeriesSequentialSemantics",
    "SEAEtaQuotientSemantics",
    "SEAEtaWeightedBounds",
    "SEAEtaWeightedIndices",
    "SEAEtaWeightedWork",
    "SEAEtaPowerSumsLoop",
    "SEAEtaPowerSumsBounds",
    "SEAEtaPowerSumsWork",
    "SEAEtaPowerSumsSemantics",
    "SEAEtaNewtonWeights",
    "SEAEtaJBasisWork",
    "SEAEtaJBasisSemantics",
    "SEAEtaExtractionPrefix",
    "SEAEtaExtractionWork",
    "SEAEtaResidualScan",
    "SEAEtaExtractionLoop",
    "SEAEtaExtractionBounds",
    "SEAEtaExtractionSemantics",
    "SEAEtaExtractionBasis",
    "SEAEtaExtractionRowWork",
    "SEAEtaExtractionRowCorrectness",
    "SEAEtaExtractionRows",
    "SEAEtaExtractionPrepared",
    "SEAEtaNewtonSum",
    "SEAEtaNewtonHeights",
    "SEAEtaNewtonDivision",
    "SEAEtaNewtonWrite",
    "SEAEtaNewtonProducts",
    "SEAEtaNewtonLayout",
    "SEAEtaNewtonGeneration",
    "SEAEtaNewtonStageBounds",
    "SEAEtaNewtonStage",
    "SEAEtaNewtonLoop",
    "SEAEtaNewtonLoopCounts",
    "SEAEtaNewtonSemantics",
    "SEAEtaNewtonLoopRecovery",
    "SEAEtaNewtonHostAgreement",
    "SEAEtaNewtonTotalBridge",
    "SEAEtaNewtonSourceInputs",
    "SEAEtaNewtonHistoryBounds",
    "SEAEtaNewtonNormSource",
    "SEAEtaNewtonSourceExtraction",
    "SEAEtaNewtonPolynomialInputs",
    "SEAEtaNewtonCanonical",
    "SEAEtaNewtonPolynomialSource",
    "SEAEtaNewtonCoreWork",
    "SEAEtaNewtonCoreResults",
    "SEAEtaLevelTrial",
    "SEAEtaLevelWork",
    "SEAEtaLevelGuard",
    "SEAEtaTrim",
    "SEAEtaTrimWork",
    "SEAEtaNormalizeWork",
    "SEAEtaEntryChecks",
    "SEAEtaEntryData",
    "SEAEtaEntryDomains",
    "SEAEtaNormalizedBounds",
    "SEAEtaNormalizedCore",
    "SEAEtaGeneratorWork",
    "SEAEtaGeneratorResults",
    "SEAFieldScalarWork",
    "SEAFieldPowerWork",
    "SEAElkiesFallingWork",
    "SEAElkiesMonomialScale",
    "SEAElkiesMonomialWork",
    "SEAElkiesPartialStep",
    "SEAElkiesPartialStream",
    "SEAElkiesPartialLayout",
    "SEAElkiesPartialControl",
    "SEAElkiesPartialSemantics",
    "SEAElkiesPartialWork",
    "SEAElkiesPartialInputs",
    "SEAElkiesPartialNative",
    "SEAWorkResult",
    "SEAFieldInverseWork",
    "SEAFieldDivisionWork",
    "SEATangentWork",
    "SEATangentSemantics",
    "SEAFieldTangentWork",
    "SEAFieldTangentDomain",
    "SEAQuotientReductionWork",
    "SEAQuotientProductWork",
    "SEAQuotientSumWork",
    "SEAQuotientConstantWork",
    "SEAQuotientConstructionWork",
    "SEAQuotientInverseWork",
    "SEAQuotientInverseAgreement",
    "SEAQuotientPowerWork",
    "SEAQuotientDivisionWork",
    "SEAQuotientArithmeticWork",
    "SEAStateResult",
    "SEASparsePartialCore",
    "SEASparsePartialWork",
    "SEASparsePartialSemantics",
    "SEAQuotientPartialInstance",
    "SEAQuotientPartialWork",
    "SEATangentPartialInstance",
    "SEATangentPartialWork",
    "SEASparsePartialInputs",
    "SEAProgramSeal",
    "SEAProgramWork",
    "SEAProgramSemantics",
    "SEAProgramDomain",
    "SEAGenericTargetProgram",
    "SEAScalarTargetWork",
    "SEAQuotientTargetWork",
    "SEAQuotientTargetSemantics",
    "SEATargetInputs",
    "SEARegularTargetProgram",
    "SEARegularScalarInstance",
    "SEARegularJetInstance",
    "SEARegularTargetWork",
    "SEARegularTargetSemantics",
    "SEARegularDualCalculus",
    "SEARegularTargetAlgebra",
    "SEARegularTargetDerivative",
    "SEARegularTargetPaper",
    "SEARegularTargetInputs",
    "SEARawIntegerPowerWork",
    "SEAHeightProgram",
    "SEAHeightProgramSemantics",
    "SEAClassicRawWork",
    "SEAClassicRawSemantics",
    "SEAClassicTargetProgram",
    "SEAClassicTargetWork",
    "SEAClassicTargetInputs",
    "SEATonelliHalvingWork",
    "SEAModularRootPowerWork",
    "SEATonelliSearchWork",
    "SEATonelliNonresidueWork",
    "SEATonelliUpdateWork",
    "SEATonelliOuterWork",
    "SEAModularRootEntryWork",
    "SEAModularRootCorrespondence",
    "SEATonelliIntegerBridgeWork",
    "SEAEtaEulerBounds",
    "SEAEtaEulerWork",
    "SEAEtaSubstituteWork",
    "SEASeriesUnitConstants",
    "SEAEtaE4Schedule",
    "SEAEtaE4Values",
    "SEAEtaE4Work",
    "SEAEtaJUnitWork",
    "SEAEtaJUnitSemantics",
    "SEASeriesExactDivision",
    "SEASeriesEuclidStart",
    "SEASeriesModularDivision",
    "SEASeriesModularWork",
    "SEASeriesDivisionWork",
    "SEASeriesDenominatorValidation",
    "SEASeriesContextValidation",
    "SEASeriesPowerSchedule",
    "SEASeriesStreams",
    "SEASeriesPowerWork",
    "SEASeriesPowerSemantics",
    "SEASeriesInverseStep",
    "SEASeriesInverseState",
    "SEASeriesInverseLoop",
    "SEASeriesInverseWork",
    "SEASeriesDotWork",
    "SEASeriesReductionWork",
    "SEASeriesMultiplyWork",
    "SEASeriesInverseBounds",
    "PythonSquareRootPolicyWork",
    "SchoofCounterRootPolicyWork",
    "SchoofCounterSelectionWork",
    "SchoofCounterResidueWork",
    "SchoofCounterInterleavedWork",
    "SchoofCounterSelectedWork",
    "SchoofCounterBoundaryWork",
    "SchoofCheckedCounterWork",
    "SchoofFreshDivisionWork",
    "SchoofFreshPrimeContext",
    "SchoofFreshOddResidueWork",
    "SchoofFreshResidueCollection",
    "SchoofGcdDegreeBridge",
    "SchoofTwoCubicWork",
    "SchoofTwoResidueWork",
    "SchoofCurveGuardWork",
    "SchoofCheckedTwoWork",
    "SchoofCrtInverseWork",
    "SchoofCrtStepWork",
    "SchoofCrtLoopWork",
    "SchoofCrtRecoveryWork",
    "ManualSquareRootBitWork",
    "SchoofRetryBudgetShape",
    "SchoofFiniteBudgetCap",
    "SchoofRetryUniformBudget",
    "SchoofInitialRetryStep",
    "SchoofRetryResumeWork",
    "SchoofInitialRetryWork",
    "SchoofInitializedRetryWork",
    "SchoofRawRetryWork",
    "SchoofInitialRetryCorrectness",
    "SchoofGeneratedRetryWork",
    "SchoofRetainedLeafCorrectness",
    "SchoofGeneratedRetryCorrectness",
    "SchoofConstructedProperReport",
    "SchoofConstructedCoverage",
    "SchoofRetryNodeDomain",
    "SchoofReachedSplitReport",
    "SchoofRetainedRetryStep",
    "SchoofRetryResultWork",
    "SchoofRetainedAttemptWork",
    "SchoofPreparedRootTransport",
    "SchoofPartialRetryWork",
    "SchoofConstructedChildMeasure",
    "SchoofConstructedChildGeometry",
    "SchoofCoefficientGcdWork",
    "SchoofComputedSignInverse",
    "SchoofSelectedRootAlgebra",
    "SchoofWholeNormRefinement",
    "SchoofSelectedRootArrays",
    "SchoofSelectedRootWork",
    "SchoofSignRootValidation",
    "SchoofSignChildConstruction",
    "SchoofWholeNormSplitWork",
    "SchoofNormQuotientModel",
    "SchoofSignedTraceOperands",
    "SchoofSplitGcdPrefix",
    "SchoofSignedSplitRefinement",
    "SchoofComputedFactor",
    "SchoofFactorValidationWork",
    "SchoofFactorChildConstruction",
    "SchoofProperSplitWork",
    "SchoofReducedTraceOperands",
    "SchoofDerivativeWork",
    "SchoofOddTorsionChecksWork",
    "SchoofVerifiedInitialAttemptWork",
    "SchoofPreparedStartContracts",
    "SchoofPreparedAttemptWork",
    "SchoofConstructedPointAttempt",
    "SchoofPreparedAttemptMeaning",
    "SchoofCompleteAttemptCorrectness",
    "SchoofPreparedPointReads",
    "SchoofPreparedFrobeniusFrame",
    "SchoofPreparedTraceBody",
    "SchoofCandidateListWork",
    "SchoofPointScalarWork",
    "SchoofPointScanWork",
    "SchoofPointTraceWork",
    "SchoofPointAdditionWork",
    "SchoofPointPythonAdditionWork",
    "SchoofPointHostWork",
    "SchoofPointFieldLaws",
    "SchoofPointExceptionValues",
    "SchoofPointBranchRules",
    "SchoofPointDoubleWork",
    "SchoofPointEqualityWork",
    "SchoofReachedWork",
    "SchoofPointRuntime",
    "SchoofPointArithmetic",
    "SchoofPointRegisters",
    "SchoofPointSchedules",
    "SchoofPointScheduleBounds",
    "SchoofUnitCacheInvariantWork",
    "SchoofUnitCacheMeaning",
    "SchoofCanonicalNegationWork",
    "SchoofPairLinearWork",
    "SchoofPairScaleWork",
    "SchoofPairNormWork",
    "SchoofNormInverseWork",
    "SchoofPairPrimitiveMeaning",
    "SchoofUnitCacheLookupWork",
    "SchoofUnitCacheQueryWork",
    "SchoofMemoCacheQuery",
    "SchoofWeightedMemo",
    "SchoofWeightedMemoArithmetic",
    "SchoofWeightedMemoCache",
    "SchoofWeightedMemoBounds",
    "SchoofDivisionIndexWork",
    "SchoofDivisionMemoAssemblyWork",
    "SchoofDivisionPublicGuard",
    "SchoofDivisionWeightedMemo",
    "SchoofDivisionWeightedProjection",
    "SchoofDivisionWeightedEntryCore",
    "SchoofDivisionWeightedPublicTagged",
    "SchoofDivisionWeightedPublicFree",
    "SchoofWeightedReportSequence",
    "SchoofDivisionWeightedSession",
    "SchoofDivisionWeightedPublicSession",
    "SchoofDivisionWeightedAgreement",
    "SchoofDivisionBaseExpressions",
    "SchoofDivisionPrimitiveWork",
    "SchoofDivisionBaseWork",
    "SchoofDivisionTaggedWork",
    "SchoofDivisionOddWork",
    "SchoofDivisionFreeWork",
    "SchoofDivisionEvenWork",
    "SchoofDivisionEvenFinishWork",
    "SchoofRecurrenceSchedule",
    "SchoofRecurrenceCover",
    "SchoofMemoScheduleWork",
    "SchoofMemoScheduleMeaning",
    "SchoofMemoLookupWork",
    "SchoofDivisionFreeMemo",
    "SchoofDivisionMemoBounds",
    "SchoofMemoSessionWork",
    "SchoofModulusConstructionWork",
    "SchoofPreparedInitializationWork",
    "SchoofSignedFrobeniusEntryWork",
    "SchoofConstructedFrobeniusWork",
    "SchoofPreparationPrimitivesWork",
    "SchoofProjectionWork",
    "SchoofFrobeniusWork",
    "SchoofFrobeniusWorkMeaning",
    "SchoofPairProductWork",
    "SchoofPairPowerWork",
    "SchoofPairPowerMeaning",
    "SchoofBinaryPotentialWork",
    "SchoofModularSumWork",
    "SchoofCubicCacheWork",
    "SchoofReferenceProductWork",
    "SchoofReferencePowerWork",
    "SchoofSignedProductWork",
    "SchoofBinaryPowerWork",
    "SchoofModularProductWork",
    "SchoofCachedPowerWork",
    "SchoofFastCellWork",
    "SchoofFastReducerWork",
    "SchoofReverseInverseVerification",
    "SchoofReductionDispatchWork",
    "SchoofNewtonStepWork",
    "SchoofNewtonCacheExecution",
    "SchoofNewtonCacheLifecycle",
    "SchoofNewtonFastExecution",
    "SchoofNewtonPrecisionWork",
    "SchoofFixedCanonicalArrays",
    "SchoofNewtonCanonicalStep",
    "SchoofPolynomialInverseWork",
    "SchoofPolynomialInverseExecution",
    "SchoofPolynomialGcdWork",
    "SchoofPolynomialArrayBounds",
    "SchoofPolynomialArithmeticWork",
    "SchoofPolynomialEuclidExecution",
    "SchoofPolynomialEuclidWork",
    "SchoofPolynomialInverseCertificate",
    "SchoofReductionSweepWork",
    "SchoofDivisionLoopWork",
    "SchoofDivisionWrapperWork",
    "SchoofReductionWrapperWork",
    "SchoofTrimWork",
    "SchoofCanonicalCoefficients",
    "SchoofSubtractionRowWork",
    "SchoofKaratsubaNodeWork",
    "SchoofKaratsubaRecurrence",
    "SchoofKaratsubaRecursiveWork",
    "SchoofKaratsubaReachable",
    "SchoofKaratsubaBitBudget",
    "SchoofKaratsubaShape",
    "SchoofSignedArrayWrites",
    "SchoofKaratsubaSource",
    "SchoofKaratsubaEnvelope",
    "SchoofSignedArrayWork",
    "IntegerCoefficientMass",
    "SchoofSchoolbookBounds",
    "SchoofSchoolbookWork",
    "SchoofCoefficientBitBudget",
    "JacobianReductionModes",
    "JacobianPrefixGroup",
    "JacobianInfinityNormalization",
    "JacobianScalarBits",
    "JacobianScalarSource",
    "JacobianScalarAPI",
    "JacobianScalarWork",
    "P256CurveParameters",
    "IntegerJacobianScalar",
    "P256OrderPrime",
    "P256GeneratorOrder",
    "CurveCardinalityHasseBound",
    "P256CurveCardinality",
    "P256PublicConcrete",
    "P256ScalarHorner",
    "P256ScalarCoefficientStep",
    "P256ScalarCoefficientLoop",
    "P256ScalarGroupPrimitives",
    "P256ScalarIntegerBounds",
    "P256ScalarGeometry",
    "P256ScalarAbstractGroup",
    "P256ScalarTableGroup",
    "P256ScalarStepDomain",
    "P256ScalarTableLookup",
    "P256ScalarGroupLoop",
    "P256ScalarInfinity",
    "P256ScalarInfinityLoop",
    "P256ScalarGroupComplete",
    "P256ScalarByteReduction",
    "P256ScalarPublicGroup",
    "P256StandaloneNegMachine",
    "P256StandaloneNegProgram",
    "P256StandaloneNegRaw",
    "P256StandaloneNegField",
    "P256MoveMachine",
    "P256MoveProgram",
    "P256MoveCorrect",
    "P256ScalarAlgebra",
    "P256ScalarSource",
    "P256ScalarFlags",
    "P256ScalarSelection",
    "P256ScalarRaw",
    "P256ScalarPrefixes",
    "P256ScalarWork",
    "P256ScalarZero",
    "P256ScalarMachine",
    "P256ScalarProgram",
    "P256ScalarSchedule",
    "P256ScalarComplete",
    "P256WindowArithmetic",
    "P256WindowWords",
    "P256WindowBooth",
    "P256SelectLane",
    "P256SelectMachine",
    "P256SelectProgram",
    "P256SelectInvariant",
    "P256SelectHeader",
    "P256SelectStep",
    "P256SelectLoop",
    "P256SelectStores",
    "P256SelectComplete",
    "P256SelectTable",
    "P256TableAlgebra",
    "P256TableMachine",
    "P256TableProgram",
    "P256TableSource",
    "P256TableRaw",
    "P256TableLayout",
    "P256TableOrder",
    "JacobianRepresentedDomain",
    "P256TableRange",
    "P256TableGroupStep",
    "P256TableGroup",
    "P256TableArray",
    "P256TableArrayBounds",
    "P256TableWork",
    "P256TableComplete",
    "P256MulRegisterFrame",
    "P256MixedSchedule",
    "P256MixedAlgebra",
    "P256MixedRaw",
    "P256MixedField",
    "P256MixedGeometry",
    "P256MixedProgram",
    "P256MixedSource",
    "P256SimdLane",
    "P256SimdMachine",
    "P256MixedOutputProgram",
    "P256MixedOutput",
    "P256MixedCorrect",
    "P256MixedSigned",
    "P256MixedGroup",
    "P256MixedWork",
    "P256AddAlgebra",
    "P256VectorCopy",
    "P256AddRaw",
    "P256AddField",
    "P256AddGeometry",
    "P256AddProgram",
    "P256AddSource",
    "P256AddCorrect",
    "P256AddGroup",
    "P256AddWork",
    "P256PointAlgebra",
    "P256RawPointOps",
    "P256FieldPrimitives",
    "P256PointSchedule",
    "P256PointScheduleBounds",
    "P256DoubleProgram",
    "P256DoubleSource",
    "P256DoubleField",
    "P256DoubleGeometry",
    "P256DoubleCorrect",
    "P256PointCalls",
    "P256PointTransfers",
    "P256DoublePrefixes",
    "P256FieldPrime",
    "P256DoubleConcrete",
    "WordRawSelector",
    "P256RawAddition",
    "P256InlinePrograms",
    "P256InlineLimb",
    "P256InlineCorrect",
    "P256RawSubtraction",
    "P256RawSubtractionWords",
    "P256HalfWords",
    "WordRegisterControl",
    "P256HalfProgram",
    "P256HalfLimb",
    "P256SubProgram",
    "P256NegProgram",
    "P256SubLimb",
    "P256NegLimb",
    "P256PointPrimitiveAPI",
    "WordInterleavedMontgomery",
    "WordFiveAddition",
    "P256WideMontgomeryFold",
    "WordRegisterFiveViews",
    "WordProductColumn",
    "WordRegisterWideFold",
    "WordRegisterColumnLast",
    "WordRegisterProductColumn",
    "WordRegisterSixTransfer",
    "WordRegisterWideContract",
    "P256PublicMulColumns",
    "P256PublicMulFolds",
    "P256PublicMulFrames",
    "P256PublicMulStages",
    "P256PublicMulPrefix",
    "P256PublicMulSelector",
    "P256PublicMulCorrect",
    "P256DecodeProgram",
    "P256PublicMulProgram",
    "P256PublicRenamings",
    "WordRegisterSeparateFold",
    "WordRegisterZeroSelect",
    "P256DecodeFolds",
    "P256DecodeReduction",
    "P256DecodeCorrect",
    "WordRegisterRenaming",
    "WordRegisterClear",
    "WordSquareCrosses",
    "WordSquareDouble",
    "WordSquareDiagonal",
    "P256InternalSquareProgram",
    "P256PublicSquareProgram",
    "P256SquareRenamings",
    "WordRegisterViews",
    "P256SquareCrossPrograms",
    "WordRegisterDiagonal",
    "P256SquareDiagonalPrograms",
    "P256SquareDoublePrograms",
    "P256SquareProducts",
    "WordRegisterSelectReuse",
    "P256SquareReductions",
    "P256SquareTails",
    "P256SquareSource",
    "P256SquareCorrect",
    "WordRegisterMachine",
    "WordRegisterMac",
    "P256InternalMulProgram",
    "P256InternalMulRows",
    "P256InternalMulRowArithmetic",
    "P256InternalMulProduct",
    "WordRegisterFold",
    "WordRegisterFrame",
    "P256InternalMulFolds",
    "WordRegisterSubtract",
    "P256InternalMulTail",
    "P256InternalMulReduction",
    "WordRegisterBounds",
    "P256InternalMulCorrect",
    "WordMultiplyAccumulate",
    "WordSchoolbookProduct",
    "WordMontgomeryReduction",
    "WordMontgomerySelector",
    "WordMontgomeryHigh",
    "WordStateIteration",
    "P256MontgomeryFold",
    "P256MontgomeryFinish",
    "P256MontgomeryProduct",
    "P256MontgomeryDecode",
    "P256MontgomeryBoundary",
    "CanonicalPointSigns",
    "CanonicalResidueCompletion",
    "ConcreteCanonicalResidueCompletion",
    "ConcreteCompletionValidation",
    "CanonicalRootSigns",
    "BoundedResidueCompletion",
    "FiniteResidueGroupCompletion",
    "SignedCrtRepresentatives",
    "IntegerCoordinateFilter",
    "ConcreteIntegerCoordinateFilter",
    "IntegerQuadraticCharacter",
    "IntegerCurveCoordinates",
    "JacobianGroupArithmetic",
    "IntegerJacobianArithmetic",
    "JacobianWindows",
    "ZeroAwareBatchInverse",
    "ZeroAwareBatchInverseWork",
    "IntegerBatchInverse",
    "JacobianBatchDecode",
    "ManualModularPower",
    "ProjectiveIntegerLadder",
    "ConcreteProjectiveIntegerLadder",
    "AffineSignedValidation",
    "AffineMembershipWork",
    "EuclidCoefficientInvariant",
    "EuclidInverseTrace",
    "EuclidInverseWork",
    "EuclidSourceExecution",
    "AffineIntegerHeight",
    "AffineFormulaFootprint",
    "AffineArithmeticWork",
    "AffinePointWork",
    "AffineScalarWork",
    "AffinePointArithmetic",
    "AffineManualInverse",
    "AffineManualAddition",
    "BinaryScalarLoop",
    "AffineScalarArithmetic",
    "AffineCanonicalCoordinates",
    "BinaryScalarCounts",
    "CanonicalScalarArithmetic",
    "AffineCoordinateValidation",
    "LimbWordArithmetic",
    "LimbArrayLoops",
    "LimbSourceLayout",
    "LimbSubtractionCompletion",
    "SignedWordMask",
    "BoundedTableWalk",
    "BoundedGroupSearch",
    "BoundedTableInsertion",
    "BoundedProbeCounts",
    "BoundedTableCapacity",
    "BoundedWalkCounts",
    "CanonicalRootCompletion",
    "CanonicalRootSource",
    "CanonicalPointKey",
    "CoordinateSourceScan",
    "ConfiguredGroupSearch",
    "ConfiguredCurveSearch",
    "ConfiguredSearchCounts",
    "BinaryAffineSemantics",
    "PackedAffineInput",
    "PackedAffineController",
    "BinaryAffineReadout",
    "PackedAffineParticular",
    "PackedAffineSolver",
    "PackedAffineKernel",
    "PackedAffineComplete",
    "PackedAffineUnique65",
    "PackedAffineLength65",
    "PackedAffineWork",
    "HighestBitElimination",
    "HighestPivotIndependence",
    "HighestPivotReduction",
    "HighestPivotInsertion",
    "HighestPivotSourceLoop",
    "HighestPivotScan",
    "HighestPivotPairedSelector",
    "HighestPivotOutput",
    "BinaryFreeColumns",
    "PackedFreeVector",
    "ComputedBinaryKernel",
    "BinaryProvenanceReplay",
    "BinaryKernelCertificate",
    "GeneratedBinaryCertificate",
    "BinaryColumnController",
    "BinaryColumnInvariant",
    "BinaryColumnRank",
    "PackedColumnController",
    "BinaryInputPreparation",
    "BinaryControllerWork",
    "CompleteBinaryController",
    "PackedMatrixSemantics",
    "BinaryRowSpan",
    "BinaryPivotSweep",
    "BinaryPivotSearch",
    "PackedPivotRefinement",
    "PackedRowConstruction64",
    "PackedBinaryIndependence",
    "SelectedPackedWindow",
    "SourceSelectedWindow64",
    "PolynomialNormalization63",
    "FixedWidthRadixOrder63",
    "PolynomialHexOrder63",
    "PolynomialFinalSort63",
    "PolynomialMultiplicity63",
    "TrialPrimeDivisors63",
    "RabinCached63",
    "RabinSource63",
    "PolynomialPostcondition63",
    "PolynomialFactorPipeline63",
    "YunSource63",
    "YunSeparation63",
    "PolynomialEvenCoefficients63",
    "StableMultiplicitySort63",
    "SquareFreeSource63",
    "SquareFreeDegreeBudget63",
    "EdfSource63",
    "EdfWork63",
    "EdfLinearScan63",
    "EdfFastPrefix63",
    "EdfCubicIdentity63",
    "EdfProperGcd63",
    "PolynomialWordPower63",
    "DdfCachedExactDivision63",
    "DdfCachedState63",
    "DdfCachedLoop63",
    "DdfCachedResult63",
    "PolynomialWordCanonical",
    "DdfCachedArithmetic63",
    "LllCompleteReadout62",
    "ConcreteLll62NumericalCertificate",
    "ConcreteLll62ReceiptBridge00",
    "ConcreteLll62ReceiptBridge01",
    "ConcreteLll62ReceiptBridge02",
    "ConcreteLll62ReceiptBridge03",
    "ConcreteLll62ReceiptBridge04",
    "ConcreteLll62ReceiptBridge05",
    "ConcreteLll62ReceiptBridge06",
    "ConcreteLll62ReceiptBridge07",
    "ConcreteLll62ReceiptBridge08",
    "ConcreteLll62ReceiptBridge09",
    "LllRawReceiptComposition62",
    "ConcreteLll62TableGroup09",
    "ConcreteLll62TableGroup08",
    "LllPlanarReadout62",
    "ConcreteLll62TableGroup07",
    "ConcreteLll62TableGroup06",
    "ConcreteLll62TableGroup05",
    "ConcreteLll62TableGroup03",
    "ConcreteLll62TableGroup04",
    "LllPrefixExposure62",
    "ConcreteLll62TableGroup02",
    "LllTableComposition62",
    "ConcreteLll62TableGroup00",
    "ConcreteLll62TableGroup01",
    "ConcreteLll62InitialCertificate",
    "LllScaledBasisTables62",
    "ConcreteLll62InitialTables",
    "ConcreteLll62TableBlock000",
    "ConcreteLll62TableBlock001",
    "ConcreteLll62TableBlock002",
    "ConcreteLll62TableBlock003",
    "ConcreteLll62TableBlock004",
    "ConcreteLll62TableBlock005",
    "ConcreteLll62TableBlock006",
    "ConcreteLll62TableBlock007",
    "ConcreteLll62TableBlock008",
    "ConcreteLll62TableBlock009",
    "ConcreteLll62TableBlock010",
    "ConcreteLll62TableBlock011",
    "ConcreteLll62TableBlock012",
    "ConcreteLll62TableBlock013",
    "ConcreteLll62TableBlock014",
    "ConcreteLll62TableBlock015",
    "ConcreteLll62TableBlock016",
    "ConcreteLll62TableBlock017",
    "ConcreteLll62TableBlock018",
    "ConcreteLll62TableBlock019",
    "ConcreteLll62TableBlock020",
    "ConcreteLll62TableBlock021",
    "ConcreteLll62TableBlock022",
    "ConcreteLll62TableBlock023",
    "ConcreteLll62TableBlock024",
    "ConcreteLll62TableBlock025",
    "ConcreteLll62TableBlock026",
    "ConcreteLll62TableBlock027",
    "ConcreteLll62TableBlock028",
    "ConcreteLll62TableBlock029",
    "ConcreteLll62TableBlock030",
    "ConcreteLll62TableBlock031",
    "ConcreteLll62TableBlock032",
    "ConcreteLll62TableBlock033",
    "ConcreteLll62TableBlock034",
    "ConcreteLll62TableBlock035",
    "ConcreteLll62TableBlock036",
    "ConcreteLll62TableBlock037",
    "ConcreteLll62TableBlock038",
    "ConcreteLll62TableBlock039",
    "ConcreteLll62TableBlock040",
    "ConcreteLll62TableBlock041",
    "ConcreteLll62TableBlock042",
    "ConcreteLll62TableBlock043",
    "ConcreteLll62TableBlock044",
    "ConcreteLll62TableBlock045",
    "ConcreteLll62TableBlock046",
    "ConcreteLll62TableBlock047",
    "ConcreteLll62TableBlock048",
    "ConcreteLll62TableBlock049",
    "ConcreteLll62TableBlock050",
    "ConcreteLll62TableBlock051",
    "ConcreteLll62TableBlock052",
    "ConcreteLll62TableBlock053",
    "ConcreteLll62TableBlock054",
    "ConcreteLll62TableBlock055",
    "ConcreteLll62TableBlock056",
    "ConcreteLll62TableBlock057",
    "ConcreteLll62TableBlock058",
    "ConcreteLll62TableBlock059",
    "ConcreteLll62TableBlock060",
    "ConcreteLll62TableBlock061",
    "ConcreteLll62TableBlock062",
    "ConcreteLll62TableBlock063",
    "ConcreteLll62TableBlock064",
    "ConcreteLll62TableBlock065",
    "ConcreteLll62TableBlock066",
    "ConcreteLll62TableBlock067",
    "ConcreteLll62TableBlock068",
    "ConcreteLll62TableBlock069",
    "ConcreteLll62TableBlock070",
    "ConcreteLll62TableBlock071",
    "ConcreteLll62TableBlock072",
    "ConcreteLll62TableBlock073",
    "ConcreteLll62TableBlock074",
    "ConcreteLll62TableBlock075",
    "ConcreteLll62TableBlock076",
    "ConcreteLll62TableBlock077",
    "ConcreteLll62TableBlock078",
    "ConcreteLll62TableBlock079",
    "ConcreteLll62TableBlock080",
    "ConcreteLll62TableBlock081",
    "ConcreteLll62TableBlock082",
    "ConcreteLll62TableBlock083",
    "ConcreteLll62TableBlock084",
    "ConcreteLll62TableBlock085",
    "ConcreteLll62TableBlock086",
    "ConcreteLll62TableBlock087",
    "ConcreteLll62TableBlock088",
    "ConcreteLll62TableBlock089",
    "ConcreteLll62TableBlock090",
    "ConcreteLll62TableBlock091",
    "ConcreteLll62TableBlock092",
    "ConcreteLll62TableBlock093",
    "ConcreteLll62TableBlock094",
    "ConcreteLll62TableBlock095",
    "ConcreteLll62TableBlock096",
    "ConcreteLll62TableBlock097",
    "ConcreteLll62TableBlock098",
    "ConcreteLll62TableBlock099",
    "SEAOrderedPairWork",
    "SEAClassicBranchLayout",
    "SEAHeightProgramPositions",
    "SEAClassicBranchFrames",
    "SEANativeRootCounterWork",
    "SEAClassicTargetValues",
    "SEAStateControlWork",
    "SEAClassicRootBoundary",
    "SEAClassicControlWork",
    "SEAClassicControlResults",
    "SEAHeightProgramTotal",
    "SEAClassicSignTotal",
    "SEAClassicControlInputs",
    "SEAHeightProgramSemanticAppend",
    "SEAClassicExceptionalAlgebra",
    "SEAHeightProgramCertificate",
    "SEAClassicFieldProgram",
    "SEAClassicPolynomialBridge",
    "SEAClassicExecutionMeaning",
    "SEAClassicExceptionalProgram",
    "SEAClassicWholeMeaning",
    "SEAUnreducedTripleWork",
    "SEACoefficientIndices",
    "SEAUnreducedQuotientWork",
    "SEACoefficientSums",
    "SEACoefficientSumValues",
    "SEACoefficientDenominators",
    "SEACoefficientRowPrograms",
    "SEACoefficientRowsWork",
    "SEACoefficientOdeLoopWork",
    "SEACoefficientFieldCertificates",
    "SEACoefficientRowsMeaning",
    "SEAHeightProgramReachedMeaning",
    "SEAHeightProgramUnitValues",
    "SEACoefficientRowLayout",
    "SEACoefficientDenominatorCertificates",
    "SEACoefficientRowCompletion",
    "SEACoefficientOutputRanges",
    "SEACoefficientDirectLoopWork",
    "SEACoefficientScalarCompletion",
    "SEACoefficientOdeStructure",
    "SEACoefficientOdeCompletion",
    "SEACoefficientOdeLoopMeaning",
    "SEACoefficientOdePolynomialMeaning",
    "SEACoefficientDirectStructure",
    "SEACoefficientDirectCompletion",
    "SEACoefficientDirectLoopMeaning",
    "SEACoefficientArrayAgreement",
    "SEACoefficientCompareWork",
    "SEACoefficientBufferWork",
    "SEACoefficientCheckedWork",
    "SEACoefficientNativeBounds",
    "SEAKernelSeriesPrograms",
    "SEAKernelSeriesCost",
    "SEAKernelSeriesStructure",
    "SEAKernelSeriesUnits",
    "SEAKernelSeriesCompletion",
    "SEAKernelSeriesMeaning",
    "SEAKernelSeriesVisits",
    "SEAKernelSeriesCompose",
    "SEAKernelSeriesNativeBounds",
    "SEAKernelDenseProduct",
    "SEAKernelNormalizeWork",
    "SEAKernelMultiplyWork",
    "SEAKernelPowerBuffers",
    "SEAKernelPowerPrograms",
    "SEAKernelPowerMeaning",
    "SEAKernelPowerVisits",
    "SEAKernelResidualRow",
    "SEAKernelResidualLoop",
    "SEAKernelResidualMeaning",
    "SEAKernelExtractionPrograms",
    "SEAKernelExtractionMeaning",
    "SEAKernelZeroScan",
    "SEAKernelExtractionChecks",
    "SEAKernelHeaderWork",
    "SEAKernelCoefficientInputs",
    "SEAKernelConstructionPrograms",
    "SEAKernelConstructionMeaning",
    "SEAKernelConstructionCompletion",
    "SEAKernelConstructionIndices",
    "SEAKernelConstructionHost",
    "SEAKernelSeriesNaturality",
    "SEAKernelConstructionGeometry",
    "SEAKernelConstructionAgreement",
    "SEAVeluRowPrograms",
    "SEAVeluRowMeaning",
    "SEAVeluHeadWork",
    "SEAVeluPreparedWork",
    "SEAVeluPreparedMeaning",
    "SEAVeluHeaderWork",
    "SEAVeluValidationWork",
    "SEAVeluTargetNormalize",
    "SEAVeluTargetCheck",
    "SEAKernelDerivativeWork",
    "SEAKernelCubicWork",
    "SEAKernelValidationInputs",
    "SEAKernelGcdLoopWork",
    "SEAKernelGcdRawFinish",
    "SEAKernelGcdWork",
    "SEAKernelGcdBudgets",
    "SEAKernelGcdScreens",
    "SEAKernelGcdMeaning",
    "SEAKernelGcdRejection",
    "SEABezoutRawRowWork",
    "SEABezoutRawDivisionLoop",
    "SEABezoutRawDivisionWork",
    "SEABezoutRawEuclidWork",
    "SEABezoutRawCertificate",
    "SEABezoutRawFinishWork",
    "SEABezoutRawTerminal",
    "SEABezoutRawInverseExecution",
    "SEABezoutSchoolbookWork",
    "SEABezoutExternalWork",
    "SEABezoutAttemptWork",
    "SEABezoutOrderedChecks",
    "SEABezoutUniformWork",
)


# Exact source-checkpoint families preserve the verified import unions.
CHECKED_WRAPPER_QUERY_GROUPS = {
    "MembershipPrograms": (
        "SEAMembershipHeaderWork",
        "SEAMembershipPolynomialWork",
        "SEAFreshMembershipWork",
        "SEAFreshMembershipMeaning",
    ),
    "ElkiesImagePrograms": (
        "SEAElkiesOrdinateRead",
        "SEAElkiesPythonImageWork",
        "SEAElkiesCSharpImageWork",
        "SEAElkiesImageMeaning",
        "SEAElkiesSeedImageWork",
        "SEAElkiesPreparedImageWork",
        "SEAElkiesOriginalImageInputs",
        "SEAElkiesConstructedImageWork",
        "SEAElkiesFreshImageRuntime",
    ),
    "ElkiesKernelPrograms": (
        "SEAElkiesHomogeneousHorner",
        "SEAElkiesHornerCoefficients",
        "SEAElkiesKernelRowWork",
        "SEAElkiesKernelLoopWork",
        "SEAElkiesKernelPointWork",
        "SEAElkiesKernelPointMeaning",
        "SEAElkiesKernelRuntime",
    ),
    "ElkiesSignedRowPrograms": (
        "SEAElkiesSignedMatchesWork",
        "SEAElkiesSignedOppositeWork",
        "SEAElkiesSignedNegativeWork",
        "SEAElkiesSignedComparisonsWork",
        "SEAElkiesSignedRowWork",
        "SEAElkiesSignedRowMeaning",
    ),
    "ElkiesScanPrograms": (
        "SEAElkiesScanControl",
        "SEAElkiesScanProgram",
        "SEAElkiesScanWork",
        "SEAElkiesScanVisits",
        "SEAElkiesScanBudget",
        "SEAElkiesScanSelection",
        "SEAElkiesScanFieldMeaning",
        "SEAElkiesScanPrefixes",
        "SEAElkiesPreparedScanWork",
    ),
    "ElkiesScanGeometryPrograms": (
        "SEAElkiesScanGroupMeaning",
        "SEAElkiesScanEigenvalue",
    ),
    "ElkiesRetrySafetyPrograms": (
        "SEAElkiesScanSafety",
        "SEAElkiesImageInvariants",
        "SEAElkiesRetainedImageWork",
        "SEAElkiesScanPayload",
    ),
    "ElkiesRetryPrograms": (
        "SEAElkiesRetainedScanWork",
        "SEAElkiesRetainedSplitDomain",
        "SEAElkiesRetainedRetryStep",
        "SEAElkiesEagerAgreementWork",
        "SEAElkiesEagerTreeWork",
        "SEAElkiesEagerRetryWork",
        "SEAElkiesRetryUniformBudget",
        "SEAElkiesRetryGeometry",
    ),
    "ElkiesWrapperGuardPrograms": (
        "SEAElkiesCheckedGuards",
        "SEAElkiesInitialDomain",
        "SEAElkiesInitializedRetry",
    ),
    "ElkiesWrapperPrograms": (
        "SEAElkiesCheckedTail",
        "SEAElkiesCheckedWork",
        "SEAElkiesCheckedMembership",
    ),
    "ElkiesTraceProvenancePrograms": (
        "SEAElkiesConstructorProvenance",
        "SEAElkiesReadyRetryGeometry",
        "SEAElkiesRetainedImageMeaning",
    ),
    "ElkiesTracePrograms": (
        "SEAElkiesLeafTraceMeaning",
        "SEAElkiesCheckedGeometricPoint",
        "SEAElkiesCheckedPointMeaning",
        "SEAElkiesCheckedTraceMeaning",
    ),
}

CHECKED_WRAPPER_QUERY_CAPS = {
    "MembershipPrograms": 2048,
    "ElkiesImagePrograms": 2048,
    "ElkiesKernelPrograms": 2048,
    "ElkiesSignedRowPrograms": 2048,
    "ElkiesScanPrograms": 2048,
    "ElkiesScanGeometryPrograms": 3072,
    "ElkiesRetrySafetyPrograms": 2048,
    "ElkiesRetryPrograms": 2048,
    "ElkiesWrapperGuardPrograms": 2048,
    "ElkiesWrapperPrograms": 3072,
    "ElkiesTraceProvenancePrograms": 2048,
    "ElkiesTracePrograms": 3072,
}

MODULES += tuple(
    module for group in CHECKED_WRAPPER_QUERY_GROUPS.values() for module in group
)


def mathematics_configuration(
    source: str, closure: list[str], audits: list[str]
) -> str:
    """Keep exact single-module registry blocks, including nested modules."""
    config = tomllib.loads(source)
    entries = {entry["name"]: entry for entry in config["lean_lib"]}
    assert set(closure) <= entries.keys()
    assert all(set(entries[name].get("needs", [])) <= set(closure) for name in closure)
    for name in closure:
        entry = entries[name]
        if "." in name or "roots" in entry or "globs" in entry:
            kind = "nested-module" if "." in name else "explicit root-module"
            assert entry.get("roots") == [] and entry.get("globs") == [name], (
                f"Expected exact {kind} ownership for {name}"
            )
        else:
            assert "roots" not in entry and "globs" not in entry, (
                f"Expected ordinary root-library registration for {name}"
            )
    header, *blocks = re.split(r"(?m)^\[\[lean_lib\]\][ \t]*$", source)
    header = re.sub(
        r"^defaultTargets\s*=.*$",
        "defaultTargets = " + json.dumps(audits),
        header,
        flags=re.M,
    )
    chosen = [
        "[[lean_lib]]" + block
        for block in blocks
        if tomllib.loads("[[lean_lib]]" + block)["lean_lib"][0]["name"] in closure
    ]
    result = header + "".join(chosen)
    focused = tomllib.loads(result)
    assert {entry["name"]: entry for entry in focused["lean_lib"]} == {
        name: entries[name] for name in closure
    }
    assert focused["defaultTargets"] == audits
    assert {
        key: value
        for key, value in focused.items()
        if key not in ("lean_lib", "defaultTargets")
    } == {
        key: value
        for key, value in config.items()
        if key not in ("lean_lib", "defaultTargets")
    }
    return result


def mathematics_batches(closure, dependencies, modules):
    """Partition exact queries by their actual dependency graph.

    The polynomial/projective source closure independently fits 2 GiB but its
    union with the large symbolic query exceeded that allocation cap.
    Preserve the per-query cap by separating it, without dropping names.
    """
    flags = {}
    for module in closure:
        assert all(name in flags for name in dependencies[module])
        direct = {
            "BezoutValidationPrograms": module
            in {"SEABezoutRawRowWork", "SEABezoutRawEuclidWork"},
            "KernelValidationPrograms": module
            in {"SEAKernelDerivativeWork", "SEAKernelGcdLoopWork"},
            "KernelGeometryPrograms": module
            in {"SEAKernelConstructionHost", "SEAKernelSeriesNaturality"},
            "CoefficientPrograms": module
            in {
                "SEAHeightProgramReachedMeaning",
                "SEAHeightProgramUnitValues",
                "SEACoefficientCompareWork",
                "SEACoefficientBufferWork",
                "SEAUnreducedTripleWork",
                "SEACoefficientIndices",
                "SEAUnreducedQuotientWork",
                "SEACoefficientRowPrograms",
            },
            "ClassicPaperPrograms": module
            in {"SEAClassicExceptionalAlgebra", "SEAClassicFieldProgram"},
            "ClassicControlPrograms": module
            in {
                "SEAOrderedPairWork",
                "SEAClassicBranchLayout",
                "SEAHeightProgramPositions",
                "SEANativeRootCounterWork",
                "SEAStateControlWork",
                "SEAHeightProgramTotal",
                "SEAHeightProgramSemanticAppend",
                "SEAHeightProgramCertificate",
            },
            "ModularRootPrograms": module
            in {"SEATonelliHalvingWork", "SEAModularRootPowerWork"},
            "ClassicScalarPrograms": module
            in {"SEARawIntegerPowerWork", "SEAHeightProgram", "SEAClassicRawSyntax"},
            "RegularTargetPrograms": module
            in {
                "SEARegularTargetProgram",
                "SEARegularScalarInstance",
                "SEARegularJetInstance",
            },
            "TargetPrograms": module == "SEAGenericTargetProgram",
            "BinaryField": module == "GF128Polynomial",
            "NumericalLll": module.startswith("ConcreteLll62TableBlock"),
            "CurveCardinality": module
            in {"CurveCardinalityHasseBound", "SchoofFreshOddResidueWork"},
            "SeriesCoefficientWork": module
            in {"SEASeriesDotWork", "SEASeriesReductionWork"},
            # The adapter imports the established projective value programs.
            # Its inclusion in the symbolic query exceeded 2 GiB; the point
            # source group already imports it, so query it there as well.
            "IntegerPolynomialWork": module
            in {"IntegerCoefficientMass", "SchoofPointExceptionValues"},
        }
        flags[module] = {
            label: owns or any(flags[name][label] for name in dependencies[module])
            for label, owns in direct.items()
        }
    assert len(modules) == len(set(modules))
    groups = {
        label: []
        for label in (
            "SymbolicMathematics",
            "IntegerPolynomialWork",
            "NumericalLll",
            "BinaryField",
            "CurveCardinality",
            "SeriesCoefficientWork",
            "TargetPrograms",
            "RegularTargetPrograms",
            "ClassicScalarPrograms",
            "ModularRootPrograms",
            "ClassicControlPrograms",
            "ClassicPaperPrograms",
            "BezoutValidationPrograms",
            "KernelValidationPrograms",
            "KernelGeometryPrograms",
            "CoefficientPrograms",
        )
    }
    exact_families = {
        module: label
        for label, group in CHECKED_WRAPPER_QUERY_GROUPS.items()
        for module in group
    }
    groups.update({label: [] for label in CHECKED_WRAPPER_QUERY_GROUPS})
    for module in modules:
        label = exact_families.get(module) or next(
            (
                label
                for label in (
                    "BezoutValidationPrograms",
                    "KernelValidationPrograms",
                    "KernelGeometryPrograms",
                    "CoefficientPrograms",
                    "ClassicPaperPrograms",
                    "ClassicControlPrograms",
                    "ModularRootPrograms",
                    "ClassicScalarPrograms",
                    "RegularTargetPrograms",
                    "TargetPrograms",
                    "CurveCardinality",
                    "NumericalLll",
                    "BinaryField",
                    "SeriesCoefficientWork",
                    "IntegerPolynomialWork",
                )
                if flags[module][label]
            ),
            "SymbolicMathematics",
        )
        groups[label].append(module)
    assert sum(map(len, groups.values())) == len(modules)
    assert {module for group in groups.values() for module in group} == set(modules)
    return [
        (label, group)
        for label, group in groups.items()
        if label
        not in {
            "TargetPrograms",
            "RegularTargetPrograms",
            "ClassicScalarPrograms",
            "ModularRootPrograms",
            "ClassicControlPrograms",
            "ClassicPaperPrograms",
            "BezoutValidationPrograms",
            "KernelValidationPrograms",
            "KernelGeometryPrograms",
            "CoefficientPrograms",
        }
        and label not in CHECKED_WRAPPER_QUERY_GROUPS
        or group
    ]


SYMBOLIC_QUERY_ENDPOINT_LIMIT = 1000
SERIES_QUERY_ENDPOINT_LIMIT = 500
SERIES_PHYSICAL_QUERY_ENDPOINT_LIMIT = 250


def mathematics_query_cap(label):
    """Isolate the measured import unions needing more than the default cap."""
    if label in CHECKED_WRAPPER_QUERY_CAPS:
        return CHECKED_WRAPPER_QUERY_CAPS[label]
    return {
        "CurveCardinality": 4096,
        "TargetPrograms": 3072,
        "RegularTargetPrograms": 3072,
        "ClassicPaperPrograms": 3072,
        "KernelGeometryPrograms": 3072,
    }.get(label, 2048)


def bounded_symbolic_batches(
    batches,
    module_names,
    limit=SYMBOLIC_QUERY_ENDPOINT_LIMIT,
    series_limit=SERIES_QUERY_ENDPOINT_LIMIT,
):
    """Bound query retention while preserving whole modules and exact order.

    The 3156-endpoint union exhausted 2048 MiB during axiom interpretation.
    The extended 1093-endpoint series/eta union also exhausted that cap.
    Bound both families without dropping names or splitting a module. The
    independently isolated arithmetic/numerical families stay unchanged.
    """
    assert limit > 0 and series_limit > 0
    limits = {
        "SymbolicMathematics": (limit, "Symbolic"),
        "SeriesCoefficientWork": (series_limit, "Series"),
    }
    result = []
    for label, modules in batches:
        if label not in limits:
            result.append((label, modules))
            continue
        endpoint_limit, family = limits[label]
        chunks, current, count = [], [], 0
        for module in modules:
            size = len(module_names[module])
            assert size <= endpoint_limit, (
                f"{family} module exceeds query endpoint limit"
            )
            if current and count + size > endpoint_limit:
                chunks.append(current)
                current, count = [], 0
            current.append(module)
            count += size
        if current:
            chunks.append(current)
        result.extend(
            (label if len(chunks) == 1 else f"{label}{index:02d}", chunk)
            for index, chunk in enumerate(chunks, 1)
        )
    assert [module for _, group in result for module in group] == [
        module for _, group in batches for module in group
    ]
    return result


def mathematics_query_parts(
    label, modules, module_names, series_limit=SERIES_PHYSICAL_QUERY_ENDPOINT_LIMIT
):
    """Keep published logical groups while bounding physical inspections.

    The unchanged 496-endpoint third series query exhausted 2 GiB in the
    interpreter. Whole-module physical parts preserve its exact logical
    names, ordering and cap; the receipt records each executed part.
    """
    assert series_limit > 0
    if not label.startswith("SeriesCoefficientWork"):
        return [(label, modules)]
    parts = bounded_symbolic_batches(
        [("SeriesCoefficientWork", modules)], module_names, series_limit=series_limit
    )
    if len(parts) == 1:
        return [(label, modules)]
    return [
        (f"{label}Part{index:02d}", part)
        for index, (_, part) in enumerate(parts, 1)
    ]


def mathematics_query_source(modules, names):
    return (
        "".join(f"import {name}\n" for name in modules)
        + "\n"
        + "".join(f"#print axioms {name}\n" for name in names)
    )


def inspect_mathematics_query(
    label, modules, module_names, memory_cap, lake, lean, work
):
    names = [name for module in modules for name in module_names[module]]
    source = work / f"FocusedMathematicsAudit{label}.lean"
    source.write_text(mathematics_query_source(modules, names), encoding="utf-8")
    before = sha256(source.read_bytes()).hexdigest()
    artifacts, setup = {}, None
    for module in modules:
        setup = json.loads(
            (lean / f".lake/build/ir/Audit{module}.setup.json").read_text()
        )
        artifacts.update(setup["importArts"])
    assert setup is not None
    batch_setup = dict(setup, name=source.stem, importArts=artifacts)
    setup_path = work / f"{source.stem}.setup.json"
    setup_path.write_text(json.dumps(batch_setup), encoding="utf-8")
    print(
        f"Querying {label}: {len(names)} exact endpoints at {memory_cap} MiB",
        flush=True,
    )
    result = subprocess.run(
        [
            str(Path(lake).with_name("lean.exe" if os.name == "nt" else "lean")),
            "-M",
            str(memory_cap),
            str(source),
            "--setup",
            str(setup_path),
        ],
        cwd=lean,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    log = result.stdout + result.stderr
    (work / f"focused-axioms-{label}.log").write_text(log, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(log[-4000:])
    actual = DEPENDENCIES.findall(result.stdout)
    assert [name for name, _ in actual] == names
    assert sha256(source.read_bytes()).hexdigest() == before
    receipt = {
        "name": label,
        "modules": modules,
        "theorems": len(names),
        "memoryCapMiB": memory_cap,
        "exitCode": result.returncode,
        "querySourceSha256": before,
        "sourceStableDuringInspection": True,
    }
    return actual, receipt, log


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    assert {
        "ConcreteLll62NumericalCertificate",
        "ConcreteLll62InitialCertificate",
        "LllPrefixExposure62",
        "LllPlanarReadout62",
        "LllCompleteReadout62",
    } <= set(MODULES), "Published numerical scope requires its complete proof module"
    lean = ROOT / "lean"
    audits = ["Audit" + name for name in MODULES]
    closure, dependencies = dependency_order(audits)
    files = [f"lean/{name.replace('.', '/')}.lean" for name in closure]
    files += ["lean/lakefile.toml", "lean/lake-manifest.json", "lean/lean-toolchain"]
    files += [
        "scripts/check_mathematical_proofs.py",
        "scripts/build_lean_serial.py",
        "scripts/check_proof_coverage.py",
        "scripts/_common.py",
    ]
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in files}
    focused = mathematics_configuration(
        (lean / "lakefile.toml").read_text(encoding="utf-8"), closure, audits
    )
    with tempfile.NamedTemporaryFile(
        prefix="lakefile.mathematics-", suffix=".toml", dir=lean, delete=False
    ) as temporary:
        config = Path(temporary.name)
    config.write_text(focused, encoding="utf-8")
    atexit.register(config.unlink, missing_ok=True)
    os.environ.update(
        CRYPTOPALS_LEAN_CONFIG=str(config),
        LEAN_NUM_THREADS="2",
        LAKE_ARTIFACT_CACHE="false",
        LAKE_RESTORE_ARTIFACTS="false",
        LAKE_CACHE_DIR="",
    )
    if args.refresh:
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/build_lean_serial.py"),
                "--strategy",
                "frontier",
                *audits,
            ],
            cwd=ROOT,
            check=True,
        )
    lake = lake_path(None)
    print(
        f"Checking Lake freshness across {len(closure)} local mathematical modules",
        flush=True,
    )
    fresh = invoke(lake, audits, check_only=True)
    if fresh.returncode:
        raise RuntimeError(
            "Stale mathematics targets; rerun with --refresh\n"
            + (fresh.stdout + fresh.stderr)[-2500:]
        )
    expected, module_names = [], {}
    for module, audit in zip(MODULES, audits, strict=True):
        names = re.findall(
            r"^theorem (\w+)",
            (lean / f"{module}.lean").read_text(encoding="utf-8"),
            re.M,
        )
        printed = re.findall(
            r"^#print axioms (\S+)$",
            (lean / f"{audit}.lean").read_text(encoding="utf-8"),
            re.M,
        )
        assert printed == [f"Cryptopals.{module}.{name}" for name in names]
        module_names[module] = printed
        expected.extend(printed)
    assert len(expected) == len(set(expected))
    work = ROOT / "outputs/research/mathematics"
    work.mkdir(parents=True, exist_ok=True)
    # Keep large numerical certificates separate from symbolic mathematics
    # and binary-field arithmetic. Classification follows the actual pinned
    # dependency graph; the deep Hasse consumers use a separate 4 GiB batch.
    # Complete target programs combine guarded rational theory with cached
    # quotient arithmetic; this measured import union needs a 3 GiB batch.
    # All other exact endpoints retain their 2 GiB query cap.
    batches = bounded_symbolic_batches(
        mathematics_batches(closure, dependencies, MODULES), module_names
    )
    queried, found, logs, query_receipts = [], [], [], []
    for label, modules in batches:
        if not modules:
            continue
        names = [name for module in modules for name in module_names[module]]
        source = work / f"FocusedMathematicsAudit{label}.lean"
        source.write_text(mathematics_query_source(modules, names), encoding="utf-8")
        memory_cap = mathematics_query_cap(label)
        parts, actual = [], []
        for part_label, part_modules in mathematics_query_parts(
            label, modules, module_names
        ):
            part_actual, part_receipt, log = inspect_mathematics_query(
                part_label, part_modules, module_names, memory_cap, lake, lean, work
            )
            actual.extend(part_actual)
            parts.append(part_receipt)
            logs.append(f"== {part_label} ==\n{log}")
            (work / "focused-axioms.log").write_text("\n".join(logs), encoding="utf-8")
        assert [name for name, _ in actual] == names
        queried.extend(names)
        found.extend(actual)
        receipt = {
            "name": label,
            "modules": modules,
            "theorems": len(names),
            "memoryCapMiB": memory_cap,
            "exitCode": 0,
            "querySourceSha256": sha256(source.read_bytes()).hexdigest(),
        }
        if len(parts) > 1:
            receipt.update(queryExecutionStrategy="whole-module-parts", parts=parts)
        query_receipts.append(receipt)
    assert len(queried) == len(set(queried)) == len(expected)
    assert set(queried) == set(expected)
    found_by_name = dict(found)
    assert set(found_by_name) == set(expected)
    used = {
        name: sorted(v.strip() for v in found_by_name[name].split(",") if v.strip())
        for name in expected
    }
    assert all(set(values) <= ALLOWED_AXIOMS for values in used.values())
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == value
        for name, value in pins.items()
    )
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "toolchain": (lean / "lean-toolchain").read_text().strip(),
        "memoryCapMiB": max(batch["memoryCapMiB"] for batch in query_receipts),
        "defaultMemoryCapMiB": 2048,
        "memoryCapScope": "The default source/audit/query cap is 2048 MiB. "
        "P256CurveCardinality, P256PublicConcrete, their audits and the "
        "Hasse bridge audit/query, fresh odd-residue composition and its "
        "collection source/audits use 4096 MiB after verified 2048 MiB "
        "memory exhaustion while combining cardinality and retry-cost theory; "
        "Complete quotient-target composition, its semantics/input modules "
        "and the isolated TargetPrograms query use 3072 MiB after measured "
        "2048 MiB exhaustion combining guarded rational theory with cached "
        "quotient arithmetic. Regular scalar-jet, derivative/paper and input "
        "compositions and the isolated RegularTargetPrograms query use 3072 "
        "MiB after measured 2048 MiB exhaustion of the jet import union. "
        "Classic field-program, polynomial/returned-value and whole-root/sign "
        "bridges and the isolated ClassicPaperPrograms query use 3072 MiB "
        "after measured 2048 MiB exhaustion of the field-program proof. "
        "The other sixteen new classic control/algebra sources and audits "
        "and ClassicControlPrograms query retain 2048 MiB. "
        "All eleven coefficient/ODE sources, audits and the isolated "
        "CoefficientPrograms query retain 2048 MiB. "
        "All nine complete Velu-helper and parent-comparison sources and "
        "audits retain 2048 MiB. "
        "All ten derivative/cubic/gcd sources and audits and their separate "
        "KernelValidationPrograms query retain 2048 MiB. "
        "All thirteen raw-kernel inverse and independent Bezout sources, "
        "audits and the separate BezoutValidationPrograms query retain "
        "2048 MiB. "
        "The checked-wrapper source families retain their recorded 2048 "
        "MiB core and 3072 MiB geometry/composition allowances. Three new "
        "queries use 3 GiB: ElkiesScanGeometryPrograms, ElkiesWrapperPrograms "
        "and ElkiesTracePrograms; the other nine new families use 2048 MiB. "
        "These families preserve verified source-checkpoint import unions, "
        "including zero-endpoint program modules. "
        "Series logical groups retain their published 500-endpoint limit; "
        "their physical inspections use whole-module parts of at most 250 "
        "endpoints at 2048 MiB after the unchanged 496-endpoint query "
        "exhausted that interpreter limit. Exact coverage and axiom sets "
        "are checked across all recorded parts. "
        "Twenty-nine kernel arithmetic/index sources and audits retain 2048 "
        "MiB. Four kernel program/geometry bridges and the isolated "
        "KernelGeometryPrograms query use 3072 MiB after import-only and "
        "naturality sources exceeded 2048 MiB. "
        "The existing SEAElkiesZKernelQuotient dependency uses 3072 MiB after "
        "registered compilation exceeded 2048 MiB and a direct 3072 MiB "
        "check passed. Other retained dependency target caps are unchanged",
        "completeCheckedWrapperRegistered": True,
        "completeElkiesAttemptClosed": False,
        "fullSEACostClosed": False,
        "nextPureMathSubgate": "A6d.2e.3e complete parent Elkies attempt",
        "checkedWrapperQueryFamilies": CHECKED_WRAPPER_QUERY_GROUPS,
        "checkedWrapperQueryCapsMiB": CHECKED_WRAPPER_QUERY_CAPS,
        "theorems": len(expected),
        "localDependencyModules": len(closure),
        "lakeFreshnessChecked": True,
        "sourceSha256": pins,
        "theoremNames": expected,
        "axiomDependencies": used,
        "symbolicQueryEndpointLimit": SYMBOLIC_QUERY_ENDPOINT_LIMIT,
        "seriesQueryEndpointLimit": SERIES_QUERY_ENDPOINT_LIMIT,
        "seriesPhysicalQueryEndpointLimit": SERIES_PHYSICAL_QUERY_ENDPOINT_LIMIT,
        "axiomQueryStrategy": "dependency-family-and-endpoint-batches",
        "axiomQueryBatches": query_receipts,
        "focusedConfigurationSha256": sha256(config.read_bytes()).hexdigest(),
        "scope": "Pure mathematical generalized CRT solution sets, signed integer "
        "arithmetic, finite group search, first-insert tables, counted loop bounds, "
        "cyclic coordinate coverage, signed solution classes "
        "and integer lattice preservation; finite affine selection, exact "
        "factored orders and computed projected-power reconstruction. "
        "Exact ceiling-width square-free helper guards, nested-array lattice "
        "updates and the certified finite row receipt are included. "
        "The manual integer Newton loop has exact floor-root and logarithmic "
        "iteration-count theorems. "
        "Concrete curve-point orders are established without a module "
        "assumption on the full cofactor-bearing curve group. "
        "Manual rational normalization, signed nearest-integer rounding, "
        "finite dot/projection loops and local Gram-Schmidt size/swap "
        "identities are included. "
        "The scaled basis layout has a structural full-rank proof in every "
        "dimension, with the published host matrix identified as an instance. "
        "The complete finite Gram-Schmidt construction preserves prefix spans, "
        "orthogonality and positivity on independent input. Its used coefficient "
        "and norm tables reconstruct every input row, and independent nonempty "
        "input passes the actual zero-norm guard. The published host matrix "
        "instantiates this initialization without supplied orthogonal data. "
        "A global unit-triangular state invariant connects integer rows, "
        "orthogonal witnesses and the used source tables. Actual table "
        "initialization, integer and descending size reductions, complete "
        "adjacent swaps, finite instruction replay and the delta=99/100 "
        "outer iteration preserve that invariant and the integer lattice. "
        "The processed prefix is preserved across both source branches; "
        "reaching the end index gives the reduction inequalities. "
        "Every prefix Gram determinant equals its rational norm product; "
        "the global potential is a positive integer with the exact swap ratio. "
        "The complete source-shaped loop terminates and returns a valid reduced "
        "basis of the same integer lattice on independent input. Initial "
        "coefficient height gives an explicit polynomial potential-bit budget "
        "and swap/outer-iteration bound, instantiated on the published matrix. "
        "All reached outer states have uniform orthogonal-norm and integer-row "
        "bounds. Every internal descending frontier preserves those norms and "
        "has proved bounds on row coordinates, used coefficients, selected "
        "integer multipliers and raw integer coordinate arithmetic. Explicit "
        "polynomial binary exponents depend only on input dimensions/height; "
        "the published matrix instantiates the all-execution/frontier theorems. "
        "An integer Gram-adjugate numerator identifies every source prefix "
        "projection residual. Prefix spans and projection uniqueness give "
        "uniqueness of orthogonal witnesses, norms and used coefficients. "
        "Exact adjacent Gram-determinant ratios supply common denominators "
        "for stored coordinates/norms/coefficients; normalized numerator and "
        "denominator binary bounds follow throughout reached source frontiers "
        "and initialization projection prefixes. Guarded fresh Gram-Schmidt "
        "plus finite size/Lovasz scans accepts the total reducer's output "
        "on independent nonempty input at the source delta=99/100. "
        "Raw rational pair heights and nonincreasing normalization magnitudes "
        "cover both manual routes, including Python subtraction's extra "
        "negation/normalization and canonical agreement. The actual handwritten "
        "Euclidean recurrence has a two-step halving and quantitative iteration "
        "bound. An explicit elementary integer bit-cost model bounds source "
        "normalization, scalar operations, comparisons and signed rounding. "
        "All normalized finite dot-accumulator prefixes retain a common "
        "denominator with proved representation bounds; the literal source "
        "initialization dot and squared-norm prefixes instantiate these "
        "bounds, including the published matrix. This scalar model does not "
        "verify arbitrary-precision runtime internals or measured runtime. "
        "Canonical field bridges compose every manual normalized scalar "
        "operation. The literal dot recurrence has raw product/sum, gcd, "
        "per-step work and exact two-scalars-per-coordinate bounds. "
        "Input height supplies actual initialization dot and cached-norm "
        "projection-loop work bounds, including every reached residual prefix. "
        "Every source swap/size/Lovasz scalar expression node has derived "
        "representation bounds. Literal scalar call graphs bound both "
        "manual subtraction routes; reached used fields instantiate swap "
        "work including its zero-norm guard and all later-row updates. "
        "The published matrix instantiates these bounds without a supplied "
        "trace or temporary-size premise. The complete source initialization "
        "fold, constructors, norm guards, indexed-data charges, descending "
        "rounding/zero-skip/integer-row/coefficient/pivot loops and outer "
        "controller now have composed work bounds. A proved linear final-row "
        "height supplies fresh recomputation and size/Lovasz scan costs. "
        "Both host square expressions are identified. The whole default "
        "untraced independent-input reducer plus fresh checker is bounded "
        "by an explicit positive-coefficient degree-eleven polynomial in "
        "rows+columns+input-height+1. Ring checks every expanded coefficient. "
        "This is the stated elementary bit-cost model, not runtime/GC "
        "internals, optional arbitrary callbacks or a time prediction. "
        "Reducedness implies adjacent norm ratios, all-row bounds, first-vector "
        "approximation against every nonzero integer lattice vector, and "
        "prefix/full Gram-determinant product and Hermite bounds. A proved "
        "dimension argument handles independent competitors. Actual squared "
        "successive minima are attained, monotone, positive at positive rank "
        "and lattice-invariant. Integer Gram determinants bridge rational "
        "and real linear independence; the minima are least among all real "
        "squared radii for explicit Euclidean sums of squares. These quality "
        "theorems concern the actual computed output and original input "
        "lattice, minima and determinant. Full Gram volume is preserved. "
        "The published input instantiates quality together with program work. "
        "Relative basis primitivity gives both signs under an explicit "
        "direction gap excluding all integer multiples; a finite orthogonal "
        "certificate suffices for that gap. The stronger all-vector gap "
        "excluding only zero and the two signs is proved impossible from "
        "dimension six because of the doubled vector. Exact published "
        "branch-to-receipt composition is included; a justified wider "
        "extraction domain remains separate. A complete decision checker "
        "enforces every descending index and exact rounding choice, including "
        "zero decisions, actual Lovasz branches and forward transitions. "
        "Acceptance identifies a unique total source execution, final state, "
        "iteration count and exact integer/nested-array replay. The source "
        "computes an accepting complete trace without a supplied schedule. "
        "Sparse operation counts are at most rows times iterations; explicit "
        "published bounds follow. Eighteen kernel controls cover half signs, "
        "zeros, incorrect choices, incorrect branches, incomplete schedules "
        "and extra rounds. A single executable published-certificate guard "
        "composes with the already certified row receipt to identify row one. "
        "The full 9966-round published schedule passes this guard through "
        "bounded kernel checks and structural composition, identifying the "
        "actual source output, its exact iteration count and row one. "
        "The fixed lattice contains a shorter vector outside the "
        "specified witness's direction, proving even the meaningful first-"
        "vector direction gap false for this witness. Thus its actual "
        "certificate must preserve row-one correspondence. "
        "Canonical decision tables retain every used coefficient and norm "
        "while assigning zero to undefined unused cells. The original "
        "triangular identities prove size/swap/round projection exactly. "
        "A finite segment checker skips zero updates and composes checked "
        "cache endpoints; full accepted segments lift to the existing "
        "complete source checker. No numerical snapshot is trusted. "
        "A closed-form diagonal decomposition and uniqueness identify "
        "the actual scaled-basis initialization; its first numeric table "
        "is kernel checked. Prefix coordinates identify the actual integer "
        "sublattice and prove saturation. A finite orthogonal separation "
        "certificate isolates whole short prefixes of computed output, "
        "with an explicit reference-derived admissible radius. This does "
        "not assert that the fixed instance meets that geometric premise. "
        "Planar integer readout resolves both unit signs and arbitrary "
        "integer axis shifts modulo the positive modulus; suitable-row "
        "existence remains separate from this arithmetic implication. "
        "The actual total reducer's oriented readout is proved under a "
        "meaningful direction gap, derived from an explicit finite "
        "orthogonal reference certificate for the same integer lattice. "
        "Both signs and canonical representatives are covered; the fixed "
        "published target uses its separate exact row-one certificate. "
        "Canonical polynomial coefficient lists have unique field meaning; "
        "unit tests, division by one and congruent monic gcds are exact. "
        "A symbolic-width Frobenius cache law is instantiated at 128 bits. "
        "The actual cached DDF state derives its invariant across both "
        "unit-skipping and exact-division/modulus-reduction branches. "
        "The optimized early-stop loop terminates by decreasing list length "
        "minus degree index, preserves its product and emits classified "
        "nonunit buckets plus an irreducible terminal tail. Output degree "
        "labels are strictly increasing. Its derivative-gcd input guard "
        "accepts every valid square-free input and rejects exactly the "
        "nonsquare-free cases on the stated nonzero monic canonical domain. "
        "The actual cached gcd divides the current polynomial; the exact-"
        "quotient remainder guard always accepts the computed nonunit split. "
        "Any computed proper gcd constructs exact coprime EDF children "
        "with strictly smaller degrees. Manual binary polynomial modular "
        "powers have quotient/evaluation semantics and exponent-bit work "
        "bounds. Finite-component cardinality and the preliminary unit gcd "
        "derive the cubic identity; the exact eight mixed coefficient seeds "
        "and cubic component-selection gcd are identified. The separate "
        "linear path uses eight mixed seeds followed by only the 128 "
        "descending-bit multiples of X, with first-match completeness "
        "and at most 136 tests. The guarded cubic prefix uses at most 16 "
        "gcd tests and eight modular powers. Dimension checks, the degree "
        "base case, both prefixes, complete trace fallback and exact "
        "left-then-right recursion compose into irreducible output with "
        "product reconstruction, degree labels, exact leaf/split counts "
        "and a degree-quadratic bound on total gcd tests. No random "
        "splitter law is assigned to deterministic seeds. "
        "Yun's word-level unit guard, omitted unit layers, exact divisions "
        "and multiplicity increments refine its polynomial loop. Every "
        "source invariant is initialized and preserved. Terminal remaining "
        "is exactly one and its repeated polynomial passes the actual "
        "indexed odd-coefficient check. The indexed even-coefficient "
        "square-root list is exact, halves degree and initializes a smaller "
        "canonical monic input. Complete inseparable recursion, multiplicity "
        "doubling and manual stable sorting reconstruct the original "
        "polynomial with square-free pairwise-coprime positive layers. "
        "Equal-key subsequences and all multiplicities are preserved. "
        "Total Yun rounds are at most twice input degree; square-root "
        "depth is bounded by its bit length; output size, actual sort "
        "candidates and complete manual-sort work have degree bounds. "
        "The coefficient-count multiplicity budget is exactly polynomial "
        "degree. Computed square-free layers feed the actual cached DDF "
        "and source EDF loops, preserving source multiplicities, exact "
        "irreducible products and pairwise coprimality of all final factors. "
        "Each returned factor is traced to its computed multiplicity layer. "
        "Public manual monic normalization restores the original leading "
        "coefficient; exact word reconstruction, zero rejection and the "
        "explicit constant branch are proved for raw coefficient lists. "
        "A manual fixed-width radix renderer proves numeric coefficient "
        "tuple order equivalent to 32-digit lowercase hexadecimal ordinal "
        "order, including leading zeros. Manual stable final sorting "
        "preserves products, irreducibility, exponents and both host orders. "
        "Every returned exponent is the exact algebraic multiplicity; "
        "all monic irreducible divisors occur uniquely and factors do not "
        "repeat. The actual shrinking-remainder trial divisor loop returns "
        "exactly the degree's prime divisors. The cached Rabin loop's "
        "word gcd screens and final reduced-list equality accept exactly "
        "irreducible normalized inputs. Counted early stopping has at most "
        "n Frobenius rounds/gcds and 128*n squarings. The manual shrinking "
        "degree-budget/canonical/monic/Rabin/reconstruction postcondition "
        "checker is sound and accepts the computed sorted result. Python "
        "trimmed input and the C# additional canonical-input guard are "
        "covered. The complete checked mathematical pipeline rejects "
        "exactly zero and terminates successfully on every nonzero input. "
        "This closes M07 mathematics, not protocol execution or native "
        "runtime/library implementation verification. "
        "For M08, exact bit-vector/integer unpacking preserves binary "
        "coefficients, and independence implies injectivity of an arbitrary-"
        "width packed signature on the 17 selected directions. The actual "
        "paired subset-XOR selector's first 17 vectors retain their source "
        "signatures and independence. The existing kernel-basis certificate "
        "supplies the size guard. The same returned window, rather than an "
        "existential replacement, reaches a nonzero distinguishable vector "
        "annihilated by any 16-bit linear constraint within 131071 positive "
        "Gray indices, also for the exact bounded running integer XOR "
        "accumulator. No public-signature identity-minor or signature-injectivity "
        "premise is supplied to that composition. "
        "M09.1 composes dimension-parametric integer packing/truncation, "
        "manual shifted parity, transpose and exact nested row-major lists, "
        "including zero sizes, with the existing full-width source rows. "
        "M09.2 proves exact first qualifying pivot/minimum and empty-search "
        "conditions, counted search, computed swap and conditional XOR sweep, "
        "pivot-column clearing and preservation of prior zero-tail columns. "
        "The actual computed operation trace preserves row span, kernel and "
        "source provenance. Unsigned packed operations and the literal saved-"
        "pivot sweep refine this stage, retain width bounds, and have the "
        "same cleared/prior column bits. M09.3 proves the entire finite "
        "column controller: increasing pivots, global unit minor, leading "
        "zeros and unprocessed zero-tail invariant, including skipped "
        "columns and early full-row completion. The actual pivot count is "
        "the coefficient rank; column projection commutes with the computed "
        "trace, including an unpivoted affine right-hand side. The packed "
        "controller refines it and preserves bounds. Actual width masking "
        "and zero-row filtering preserve span, kernel and rank and retain "
        "original indices and one-bit provenance masks. The complete packed "
        "pipeline has the original rank, exact RREF columns/leading zeros, "
        "zero remaining rows and computed bounded original-row provenance. "
        "There are at most w visited columns, 2*w*r row-search/sweep visits "
        "and w*(r+1) emitted elementary operations, in the stated loop-unit "
        "model. Zero sizes and budgets are included. No preprocessing or "
        "RREF certificate is supplied. M09.4 computes exactly the ordered "
        "nonpivot coordinates and derives rank+nullity=width. The literal "
        "packed free-bit/pivot-bit OR loop equals the abstract free vector; "
        "the returned vectors are bounded, nonzero, independent and span "
        "the original kernel. Empty/full kernels and zero sizes are included. "
        "Original-row provenance replays as exact bounded integers and agrees "
        "with the low-bit XOR loop. The executable finite-array certificate "
        "core checks all bounds, distinctness, provenance, both minors and "
        "manual original equations; acceptance proves the complete kernel "
        "basis and exact claimed rank. Wrong counts/provenance reject. The "
        "generated certificate and its exported array shape/range guards "
        "accept for bounded unsigned input. Exact paired extraction, array "
        "prefixes and a quadratic extraction work bound are proved. Array "
        "arities and coordinates are explicit in the typed checker interface; "
        "no arbitrary malformed raw-list parser is claimed. No supplied "
        "rank, RREF, basis or accepted certificate is needed by the generated "
        "route. M09.5 proves the unfuelled highest-bit dictionary XOR loop "
        "total and equal to its counted reducer. Manual division bit length "
        "and 128-bit split leading-zero index arithmetic agree. Matching "
        "highest bits strictly decrease, so each input uses at most width "
        "XORs and the complete scan at most inputCount*width. The computed "
        "table preserves the input span and returns nonzero independent "
        "rows in strictly descending highest-bit order with exactly the "
        "original rank. The paired selector retains an ordered sublist "
        "of original labelled inputs whose original signatures are "
        "independent and span the reduced table; it returns exactly the "
        "requested count when the input rank suffices. Empty inputs, "
        "zero width and generic limits including 17 are covered. No "
        "successful reduction or selection trace is supplied. "
        "M10 identifies the literal coefficient mask, RHS parity/shift/OR "
        "and zero-augmented-row filter with exactly the original affine "
        "equations. The computed controller pivots only on coefficient "
        "coordinates, preserves every solution and has the original rank. "
        "The terminal contradiction scan rejects iff no solution exists; "
        "the actual conditional pivot-bit OR fold returns a bounded "
        "particular solution otherwise. The actual free-column vectors "
        "are independent and span the original homogeneous kernel; every "
        "bounded integer solution is exactly a subset XOR of these vectors "
        "with that particular solution. A whole-solver polynomial loop-visit "
        "bound and zero/empty/contradictory controls are checked. The "
        "17-by-128 flattened system is computed successfully for every "
        "target, using the existing Moore/full-rank uniqueness theorem. "
        "The exact packed integer decodes to its unique seventeen edit "
        "words. Both manual source byte-reversal routes decode exactly, "
        "and the old/new byte-length loop difference supplies the actual "
        "affine target. No successful solver output or rank certificate "
        "is supplied. "
        "M11 connects the actual repeated-point baby and giant walks in paired "
        "and split masked arrays, including first-insert duplicates and arbitrary "
        "hash collisions. Every insertion has room under the computed half-full "
        "capacity. Counted insertion/lookup scans include terminal slots and "
        "exhaustion. The actual doubling constructor is total and returns the "
        "least adequate power of two with logarithmic growth. Manual integer "
        "square root and computed allocation sizes supply all capacity premises. "
        "Both configured variants equal boundedLog, return sound results, reject "
        "iff the interval is empty, and return the exact exponent below the "
        "base order. Actual coordinate keys are injective and their XOR hashes "
        "agree. Published prime-order curve instances cover every 32-bit "
        "interval, including zero and arbitrary interval subtraction. Capacity "
        "is at most 131072; worst-case slot probes are at most twice width "
        "times capacity, without average-case hashing. The monotone coordinate "
        "scan returns the first accepted payload and next cursor, counts "
        "exhaustion exactly and covers every canonical field coordinate. "
        "Reused manual Tonelli steps now have a complete nonresidue-existence "
        "and full-scan totality proof. Their numeric minimum root equals the "
        "canonical field root, and the resulting point lift equals the existing "
        "specification. No successful table, root, nonresidue or capacity "
        "certificate is supplied. Native curve arithmetic and runtime adapters "
        "are separate obligations. "
        "M12 proves the actual signed infinite-two-complement Python mask "
        "equals Euclidean word remainder, the C# unchecked wrap and borrow "
        "comparison match the arithmetic substep, and widened additions "
        "match the carry substep while fitting 128 bits. Generic ordered "
        "word-pair loops record every flag and supply it to the next word, "
        "with exact lengths, bounded flags, prefix composition and telescoping "
        "addition/subtraction equations. Literal indexed shift/mask splits "
        "and indexed shift/sum joins equal the existing four-word layout, "
        "including computed prime words and final flags. Both selectors and "
        "both complete source arithmetic routes compose to the proved "
        "subtraction interval for canonical operands. Equality, all three "
        "branches, the exact threshold, field residue, bounded raw output "
        "and exactly eight word visits are covered. No successful trace or "
        "arithmetic certificate is supplied. Native execution, historical "
        "binary provenance, point formulas and adaptive recovery are separate. "
        "M13 extracts the remaining pure affine group arithmetic from the "
        "native-adapter boundary. Explicit identity, vertical, tangent and "
        "secant formulas equal the actual short-Weierstrass group law. "
        "The handwritten Euclidean program succeeds on exactly nonzero "
        "prime-field denominators, including signed normalization; branch "
        "equations discharge all denominator premises. Complete manual "
        "addition preserves the curve and obeys the group law. The actual "
        "unfuelled right-to-left binary scalar loop is exact on both signs, "
        "zero and infinity; every reached operation is valid. Instrumented "
        "execution counts the final doubling, takes exactly scalar.size "
        "rounds and at most twice that many group additions. Canonical "
        "integer coordinates, literal signed modular arithmetic, injective "
        "keys and the source membership guard are connected to the group. "
        "On a nonsingular curve every accepted raw input supplies its point "
        "without a supplied success certificate; addition and signed scalar "
        "programs return accepted canonical outputs. This is algorithmic "
        "mathematics, not a native compiler/ABI or historical formula proof. "
        "M13's quantitative extension proves the actual extended-Euclid "
        "coefficients have opposite signs and a conserved weighted absolute "
        "value. Every reached coefficient and quotient/product temporary "
        "is bounded by the modulus, without primality or coprimality. The "
        "generated trace includes its terminal state and refines the actual "
        "quotient/product/subtract source loop. Its iteration count is "
        "logarithmic and its explicit elementary bit-work budget cubic in "
        "the modulus width, including signed normalization. Actual unreduced "
        "affine operands and partial expressions fit 3*fieldBits+4 bits when "
        "canonical coordinates and the raw coefficient magnitude are bounded "
        "by the modulus. Both slope branches are conservatively charged, "
        "with manual Euclid, vertical-test and denominator/output "
        "normalization and loop administration. The data-dependent signed "
        "scalar arithmetic-core "
        "projection is bounded by a polynomial cubic in field width and "
        "quadratic in scalar width, including negation and the last doubling. "
        "The published field is instantiated at 128 bits. These are explicit "
        "elementary arithmetic charges, not native timing. The signed-input "
        "extension checks raw integer coordinates before any canonical "
        "conversion. Acceptance is equivalent to representation by a curve "
        "point; negative, oversized and off-curve coordinates are rejected "
        "before both scalar signs and zero. The explicit negative branch "
        "rechecks the negated point and equals the checked signed program. "
        "A separate membership cost projection charges every curve-equation "
        "operand, reduction and comparison, and composes validated addition "
        "and signed scalar budgets. Arbitrarily large rejected coordinates "
        "retain their own input-width comparison charge; polynomial work "
        "is charged only after canonical range checks. Both raw coefficient "
        "heights are explicit. These extend the scalar-core projection to "
        "cover API membership checks in the same elementary work model. "
        "The projective integer ladder extension proves the actual reduced "
        "accumulator-style square-and-multiply program, its canonical output "
        "and logarithmic round/product counts. Every integer projective "
        "update and the complete fixed-width fold refine the field ladder, "
        "including the final manual Fermat power and degenerate states. "
        "The scalar guard accepts exactly the nonnegative values below "
        "2^field.size. Composition with the existing base and twist geometry "
        "covers all accepted scalar values and arbitrary signed coordinates. "
        "M15a/b prove the actual zero-aware prefix and reverse batch-inverse "
        "passes, all stored prefixes and the final product nonzero, exact "
        "elementwise output including zeros, and instrumented counts of "
        "two arithmetic-pass visits per input, three products per nonzero "
        "input and one inversion. Reduced integer passes refine that field "
        "program on canonical denominators; the manual Euclidean inversion "
        "succeeds without a supplied success certificate. Complete affine "
        "and shifted/scaled coordinate batch decoders preserve lengths, "
        "order, canonical values and infinity markers. No geometric "
        "on-curve premise is needed for this coordinate decoding theorem. "
        "M15c connects the Jacobian formulas to the actual short-Weierstrass "
        "group, including equal, opposite, distinct and infinite points. "
        "Reduced integer mixed addition and doubling cover both host "
        "infinity encodings and fourth-power normalization variants. "
        "Reached coordinates remain canonical. The computed repeated-add "
        "window stores each current point before updating and returns the "
        "exact next cursor; chunk composition and complete affine and "
        "shifted/scaled decoded group progressions are proved. The group "
        "domain has characteristic other than two, stated explicitly. "
        "M16 connects the actual signed integer Euler decoder and its "
        "defensive branches to the field quadratic character. Normalized "
        "short-Weierstrass and Montgomery cubic tests accept exactly the "
        "coordinates with a square root, including zero. Complete manual "
        "canonical root lifting and the bounded first-success scan compose, "
        "with exact next cursor and exhaustion counts. Prime and odd-field "
        "domain premises are explicit; no accepted-run certificate is supplied. "
        "A1 proves the complete integer coordinate filter equals the existing "
        "field predicate, including every projected period and divisor test. "
        "The returned projection is canonical and nonzero; full scans reject "
        "iff all field inputs reject and first-success work is bounded by a "
        "witness offset. The seven published prime scans take exactly five "
        "tests and return their certified seed-six projections; the combined "
        "scan takes exactly one test and returns its certified seed-1000 "
        "projection. Every relevant fixed-width scalar call fits its guard. "
        "The word-arithmetic extension proves bounded MUL/ADD/ADC rows, exact "
        "manual schoolbook multiplication, all n0'=1 Montgomery folds and "
        "correction digits, raw and canonical bounds, low/high rearrangement, "
        "extended-word subtraction/restore, concrete four-fold P-256 reduction "
        "and the complete normalized manual product and decoder. A closed raw "
        "counterexample proves noncanonical output is possible. All 156 literal "
        "internal-multiplier instructions now refine that complete manual model, "
        "including every product row, rotating fold, preserved final carry, "
        "high-half ADC and fifth-word subtraction/restore. Every instruction "
        "prefix preserves word and carry/borrow bounds on checked operands; "
        "the complete program and all partitions are explicit checked data. "
        "Both literal optimized square programs now refine the complete manual "
        "square on every bounded input: six cross products, doubled carries, "
        "four diagonals, four folds, actual carry clearing, addition, selector "
        "and public word-array transfers. All 119 internal and 127 public "
        "instructions are retained, both results agree, and every instruction "
        "prefix preserves word/flag bounds. Raw residue, canonical-input "
        "output and the exact raw canonicality threshold compose. All 60 "
        "literal decoder instructions now equal the complete manual decoder "
        "on every bounded raw input, including actual zero destinations, "
        "the shortened selector, fixed transfers and every-prefix bounds. "
        "The general interleaved column/reduction recurrence equals full "
        "Montgomery reduction in every width. Every actual public product "
        "column, separate high carry update, sixth carry word, rotating "
        "five-word fold and cleared old low word is connected to that "
        "recurrence. All 162 public multiplication instructions equal the "
        "complete manual product on every bounded raw input; both literal "
        "multipliers agree. Raw/canonical contracts, the literal boundary "
        "counterexample and every prefix bound compose. All five word "
        "schedules and all 624 instructions have complete arithmetic "
        "refinement. The point-primitives extension proves both literal "
        "19-instruction inline macros on every bounded raw input and the "
        "exact sum wrap threshold. Both manual subtraction loops have "
        "complete raw subtraction semantics and an exact residue iff. The "
        "literal 19-instruction subtraction and 28-instruction conditional "
        "ordinate negation derive the actual latched zero flag and all "
        "conditional moves. The complete 20-instruction halver preserves "
        "the 257th carry, original parity, four restores and cross-word "
        "shifts. All five point primitives retain their raw values and "
        "every instruction prefix has bounded words and flags. Halving "
        "preserves the field residue on all raw inputs, and canonical "
        "inputs give canonical halves. Conditional negation preserves "
        "noncanonical zero representations. Canonical-looking wrong "
        "residues from wrapped sums/differences are proved, not hidden by "
        "normalization. Total bounded-word APIs compose these contracts. "
        "The complete historical point-double dataflow now refines all "
        "nineteen raw arithmetic operations, including all 48 scheduled "
        "loads, stores, copies and calls. Unproved callee banks are killed; "
        "every read and every prefix succeeds from the supplied input. "
        "All reached words, integers, frame slots and outputs are bounded. "
        "Every call is linked to its complete literal arithmetic program "
        "and every instruction prefix; all four-word MOV schedules, flag "
        "preservation and frame-address disjointness are proved. The exact "
        "cost is 1310 primitive arithmetic instructions and 116 transfers. "
        "An unconditional theorem returns the exact raw final coordinates. "
        "Ten explicitly computed range gates suffice for the complete "
        "Montgomery field trace, Jacobian a=-3 double and actual group law, "
        "including infinity and vertical tangents. These gates are diagnostic "
        "mathematical hypotheses, not source-added guards. A nine-node "
        "recursive Lucas certificate proves the actual P-256 modulus prime "
        "and instantiates the result in its concrete ZMod field. Full point "
        "addition now refines all 23 raw operations and 66 dataflow steps, "
        "including overwritten temporaries and all known-bank bounds. Its "
        "12 literal MOVOU output operations use bounded 128-bit vectors; "
        "both word halves reconstruct the original coordinates with every "
        "prefix bound. The exact cost is 2481 arithmetic instructions and "
        "196 word transfers. Every bounded input pair returns exact raw "
        "coordinates. Seven computed range gates give the complete decoded "
        "field formula. An exact iff characterizes agreement with the "
        "complete geometric adder, covering both infinite inputs, distinct "
        "and opposite finite points, and coincident vertical tangents. "
        "Single-infinity and nonvertical coincident failures are proved, "
        "including different projective scales. Group composition and "
        "actual P-256 field instantiation use that exact domain; no missing "
        "branch is inserted into the source. Complete mixed addition now "
        "proves its 18 raw operations, 48 dataflow steps and 75 literal "
        "output instructions. Every internal multiplication instruction "
        "preserves the right bank, justifying the reused z coordinate. "
        "Exact SIMD lane comparisons, broadcasts, masks, both conditional "
        "choices and every output store compose on all bounded inputs. "
        "The full 64-bit input sign and low-32-bit selector/zero flags "
        "are distinguished, including noncanonical signed zero. The signed "
        "value computation takes exactly 1969 instructions in this model. "
        "Seven reached range gates suffice for the complete field trace; "
        "the exact mixed geometric-domain iff exposes infinity/equality "
        "failures. The actual group theorem includes both signs and every "
        "selection branch, and needs range/geometric premises only when "
        "that branch publishes the arithmetic result. The exact computed "
        "sixteen-point table now includes all 31 original caller steps, "
        "eight doubles, seven full additions and sixteen twelve-word "
        "stores. Every raw register, table and actual 192-word Array "
        "prefix is bounded. The array program refines the complete "
        "unknown-slot machine; all stores preserve other rows and their "
        "internal word prefixes. Literal-word and raw integer tables "
        "agree at all sixteen entries on arbitrary bounded inputs. All "
        "fifteen calls have computed range checks, totaling 129 primitive "
        "gates. The group theorem derives every full-add geometric "
        "condition from the input being identity or having order at "
        "least fifteen, including infinite order. The exact source array "
        "then represents P through 16P; its concrete field uses the "
        "existing Lucas prime certificate. The cost is 30147 expanded "
        "point-program instructions and 192 caller word copies in the "
        "stated model. The literal sixteen-row table lookup now includes "
        "all 47 source instructions and 407 executed instructions, with "
        "independent wrapping 32-bit lanes, every vector load/store, exact "
        "byte addresses, XOR accumulator invariant and tested AX loop. "
        "Indices one through sixteen select their actual rows; zero and "
        "other low-32-bit values return the exact zero point. High index "
        "bits do not affect selection, all twelve output words are written "
        "and outside words are preserved. The complete computed 192-word "
        "table and its group multiples compose with this literal scan. "
        "Four-word window extraction equals the integer quotient at every "
        "bit position below 256, retaining wrapping shifts/addition and "
        "Go's shift-by-64 zero. The manual C# route explicitly handles its "
        "different masked shift count. Literal unsigned boothW5 equals "
        "signed arithmetic recoding on every six-bit input; every actual "
        "top/loop/low source window and the omitted zero top sign compose. "
        "The actual standalone 24-instruction negation and 44-instruction "
        "conditional copy now compose with the entire raw scalar caller. "
        "Correction-free p-y has its exact raw result, full-width condition, "
        "in-place stores and sharp field-validity iff; a wrapped borrow "
        "contributes one Montgomery unit. The copy retains its fused "
        "PANDN memory operands, low-word condition, every store and outside "
        "preservation. The extracted ten-call point-register program "
        "derives every read from the known running point and equals the "
        "retained arithmetic DAG, including bypassed values. The complete "
        "computed-table, top-lookup, tested fifty-step loop and separate "
        "low-step route returns exact bounded raw values, with every caller "
        "and expanded callee prefix. The actual OR flag stays at most 31 "
        "and its zero history excludes the final low digit as in source. "
        "Accepted integer inputs derive successful return and invalid "
        "inputs reject exactly. Scalar zero returns the exact raw zero "
        "point, without assuming behavior of discarded double/add results. "
        "The source has 263 doubles and 58 full additions including table "
        "construction, 52 lookups, 51 negations and 102 copies. Work in the "
        "stated mixed point/control instruction model is exactly 557180, "
        "with 192 caller word copies separate. The complete source-order "
        "signed Horner identity and branch-sensitive computed raw-domain "
        "checks now imply the final scalar group result, through both "
        "literal word output and the accepted bounded integer API. Table "
        "geometry is checked from reached h/r residues, without an order "
        "premise. Zero scalars and all bounded infinity inputs bypass "
        "unneeded range gates. Manual byte reduction uses one subtraction "
        "per bit and composes with the public wrapper; unreduced scalar "
        "periodicity has an explicit point-annihilator premise. These are "
        "supplemented for the actual standard curve by a ten-node scalar-order "
        "Lucas proof, 32 exact generator blocks, Hasse/Lagrange cardinality "
        "and the proved annihilator of every curve point; its public theorem "
        "therefore needs no supplied order/period premise. The general reduced "
        "Jacobian prefix APIs now cover arbitrary starting group points, exact "
        "descending source bits, both fourth-power reduction choices, C# infinity "
        "normalization, signed-input rejection iff, exact cross-language raw "
        "coordinates and outer-loop double/add call counts. The coefficient "
        "bit-work extension proves signed l1 envelopes for the actual source "
        "schoolbook updates, every partial row and completed-row prefix, "
        "both hosts' exact update counts, Python zero-row skipping and the "
        "complete normalized schoolbook arithmetic-core cost in input "
        "lengths and coefficient/modulus bit sizes. The exact source Karatsuba "
        "arrays now have derived lengths and write safety, signed bounds at "
        "every reachable recursive call and every recombination prefix, "
        "complete recursive/normalized arithmetic costs, a universal quadratic "
        "bound including unbalanced fallbacks, and a sharper three-branch "
        "bound for equal input lengths. Canonical schoolbook reduction and "
        "nonmonic division now have exact operation/offset counts, p^2 "
        "pre-modulo operand bounds, telescoping trim counts and complete "
        "per-call budgets. Generated polynomial Euclid computes its own "
        "trace and sharp coefficient/opposite-remainder length potential, "
        "including the final discarded coefficient. Plain gcd and the full "
        "inverse have source results and complete arithmetic budgets; the "
        "nonunit terminal test is exact, and both final literal guards "
        "accept every unit input with a canonical positive-degree modulus, "
        "including nonmonic moduli. All scalar inverses use the proved "
        "manual algorithm. The canonical cached Newton engine has exact "
        "native width traces, identical raw-Python/normalized-C# results, "
        "every reached cache certificate, precise hit and reset behavior, "
        "complete step/request costs and a session bound valid for tiny "
        "consecutive requests. Its actual fast-reducer quotient and high "
        "guard compute the canonical remainder from the generated cache. "
        "Raw subtraction and every native finish operand have derived bit "
        "bounds. Complete fast-call costs include normalization, cache access, "
        "both products, high guards, low output, copies and administration. "
        "The positive-width reciprocal verifier always accepts a certified "
        "cache and has a complete work bound, including its full product. "
        "Actual degree-96 dispatch retains the certified cache, returns equal "
        "canonical Python/C# arrays and selects the complete per-call budget. "
        "Cached polynomial powers now thread the actual generated cache, "
        "accept arbitrary signed/unreduced bases with explicit height/width "
        "bounds, derive every returned array/state bound and charge all "
        "multiplications plus exponent tests/parity/shifts and the final "
        "unused square. Exact rounds and popcount-style call counts agree "
        "with source binary power after erasing the certified cache. "
        "A quotient-ring correctness theorem covers every monic degree; "
        "literal canonical remainders cover positive degree or exponent, "
        "with the zero-exponent [1] edge stated separately. Standalone "
        "reference powers additionally cover general nonmonic divisors and "
        "charge a computed manual scalar inverse on every product. Exact "
        "five-product/two-sum pair multiplication loads the cubic in source "
        "order. A state potential charges its lazy first fill only once "
        "through pair powers, with exact arrays, signed input bounds, "
        "canonical results and every binary round/final square. Evaluation "
        "at every quotient-modulus root proves power semantics for either "
        "valid cubic-root sign. All corresponding signed-exponent APIs "
        "reject negatives. The actual Frobenius call now composes four "
        "cached polynomial powers, the extra product and two complete "
        "projections, with source-order X/F/root reads and one-time lazy "
        "cubic potential. C# reduces X and the stored root afresh; Python "
        "reads its eagerly prepared values. Complete work, all returned "
        "coordinate/state bounds and exact binary counts compose. At "
        "every quotient-modulus root, the actual images evaluate to the "
        "first and second Frobenius powers for the stored ordinate sign. "
        "One-time nonmonic modulus construction now computes the manual "
        "leading inverse and proves both native normalization arrays equal, "
        "with exact degree/root preservation and complete work for signed "
        "input coefficients. Generated eager Python and lazy C# construction "
        "derive the prepared-state contract. Python root acceptance is "
        "exactly its polynomial square-root congruence; the C# constructor "
        "stores the raw root without an invented check. Complete signed "
        "entry covers even rejection and negative-odd X reads before inner "
        "rejection, preserving state and charging every reached operation. "
        "The complete construction-to-call cost and original-modulus image "
        "theorems have no supplied prepared-state premise. Literal tagged and "
        "division-free memo schedules preserve repeated reads, distinct even "
        "child orders, eager division-free seeds and a shared prepared fourth "
        "power. A dependency-closed halving-band cover proves logarithmic "
        "distinct-key, miss and read bounds. Both manual value evaluators "
        "project to those schedules; persistent tagged sessions have bounds "
        "over the actual supplied index list. A manual linear-cache reference "
        "has complete key-comparison, lookup and insertion-work envelopes. "
        "Python division-free membership plus hit retrieval is counted "
        "separately. Every cached value has a derived quadratic degree and "
        "canonical field-height bound, including characteristic-divisible "
        "indices; eager seeds are retained even for roots below four. "
        "Raw division-polynomial bases now derive all signed temporary "
        "heights, including the explicit two-product integer cube route and "
        "its equality with integer power. Source-sized normalization, literal "
        "base values and eager division-free setup have complete local "
        "arithmetic budgets. Tagged multiplication/cubing retain every "
        "conditional cubic product and C# cubic normalization. Both tagged "
        "recurrences derive every ordinary-product operand bound, every "
        "returned temporary and their full local arithmetic budgets. The "
        "division-free route keeps one prepared factor, its exact seven/five "
        "product lists, differences and local costs. The checked tagged even "
        "finish derives quotient length/canonicality, proves the leading "
        "inverse of one is computed, charges exact cubic division, C# inverse "
        "of two and scaling, and preserves both rejection guards. Raw signed "
        "a/b reduction work and computed inverse-of-two value/canonicality "
        "are included. A weighted value-computing memo evaluator now "
        "erases exactly to the manual recurrence and derives all operand "
        "and cache invariants. Actual miss arithmetic and manual cache "
        "scans have complete source-shaped bounds, including the Python "
        "division-free extra hit retrieval. Signed public guards preserve "
        "short-circuit rejection and unchanged cache state. Fresh input "
        "normalization, computed inverses, eager free setup, final output "
        "normalization and retained tagged public sessions compose over "
        "the actual supplied index list, including repetitions. Both "
        "weighted public routes return the previously verified canonical "
        "division-polynomial arrays; Python/C# outputs agree and have the "
        "classical pre-psi meaning. Control charges are conservative "
        "arithmetic envelopes, and cache work models a proved manual "
        "linear reference rather than host hash-table internals. All "
        "generated prime-field children succeed; grouping native primitive "
        "work by its active miss preserves additive costs despite native "
        "parent/child arithmetic interleaving. This closes division-polynomial "
        "memo preparation. Source pair addition, native negation, subtraction, "
        "full-product scalar multiplication and the three-product norm now "
        "have complete generated-state arithmetic bounds and rootwise field "
        "meaning for either valid ordinate sign. Python length-preserving "
        "negation equals the normalized C# output on canonical arrays. "
        "Scalar calls retain every one of the source pair product's five "
        "products and two sums, including zero-coordinate work and cubic "
        "reads. The norm preserves source order and charges lazy first fill "
        "once through a state potential. Every checked norm-inverse attempt "
        "has a complete bound, including nonunit rejection; successful "
        "canonical output shape and degree are derived. A manual linear "
        "unit-cache reference has full structural comparison and immutable "
        "copy envelopes. Actual zero/unit queries retain every generated "
        "norm/inverse cost on failure, preserve exact result/cache erasure, "
        "derive unique bounded certified entries and cache growth, and "
        "prove successful zero tests at every compatible root and either "
        "ordinate sign. Rejected inverse attempts insert no unit entry, "
        "while their reducer/cubic state and reached work remain charged. "
        "This closes the remaining pair/zero-query primitive cost gate. "
        "Another 61 endpoints compose reached-work reports, cache-independent "
        "query erasure and generated register schedules for the source-order "
        "double/add/equality arithmetic blocks. Every operand and cache bound "
        "is derived along the schedule. Exact formula erasure, literal "
        "operation counts and complete block work include CSharp curve-a "
        "reads before the inner square, Python wrapper operand order, and "
        "all work/state retained when the subsequent query splits. "
        "This closes the straight-line portion A6d.2b.1 only. "
        "A6d.2b.2 now adds 65 endpoints for derived manual field laws at "
        "compatible roots and both ordinate signs, exact split-coordinate "
        "erasure, and complete source double/add/equality reports. Every "
        "short-circuit, infinity, equal/vertical and failed-query branch "
        "has complete arithmetic/cache work. Python retains its repeated "
        "base arithmetic and literal guards; their unreachable h-zero "
        "branch is excluded by the actual prior query reply and exact "
        "array erasure. Equality queries both z coordinates before its "
        "infinity decision. Public reports derive canonical returned "
        "coordinates, field-operation meanings and each exact failed "
        "query without assuming successful inverses or point attempts. "
        "A6d.2b.3 adds 33 endpoints for the complete nonnegative scalar "
        "and candidate loops, manual match accumulation/reversal, exact "
        "unique or ambiguous selection, and their composed trace report. "
        "Tests, shifts and list work are charged in source order; the "
        "scalar's final unused double is executed while the scan's last "
        "unused addition is omitted. Earlier match work survives any "
        "later split. Runtime/coordinate invariants, exact source-value "
        "erasure, all prefix work and query growth compose without a "
        "successful attempt premise. Actual integer field-mod-ell inputs "
        "have the proved natural scalar domain. A6d.2b.4 adds 38 endpoints "
        "for complete fresh component attempts from original signed "
        "coefficients. Computed monic normalization, eager/lazy initialization, "
        "initial point getters, signed Frobenius, remainder arithmetic and "
        "scan setup compose with every point/selection prefix. Actual "
        "starting contexts, stored values, canonical points and certified-unit "
        "runtime invariants are derived, without assuming initialization or "
        "execution success. Exact split coordinates survive all layers. "
        "The geometric theorem derives an exact trace or an exact split "
        "on the established torsion/Frobenius domain; no wrong, missing or "
        "ambiguous return is possible there. This closes A6d.2b; complete "
        "factor/sign retry costs are next in A6d.2c. "
        "Complete component attempts are closed; full retries/counters/controllers "
        "and prime-selection bit-cost composition remain open. "
        "A6d.2c.1 closes reached failure operands and the one-time odd-torsion "
        "prechecks in 50 endpoints. Canonical shape, strict modulus-degree "
        "bounds, coefficient heights and nonunit failure are derived for "
        "the actual split payload. Derivative preparation and both computed "
        "inverse checks have complete rejection and accepted work, including "
        "the lazy cubic potential. Their reached state feeds the first trace "
        "without repeating construction. Squarefreeness and cubic coprimality "
        "derive global acceptance; under these geometric input laws the "
        "new result equals the established full attempt's result. All failure "
        "prefixes and unit-cache preservation are included. A6d.2c.2a adds "
        "92 endpoints for the full quotient-polynomial norm identity, every "
        "signed trace coordinate, actual recomputed-norm/plain-gcd prefix, "
        "computed proper factors, both literal division/product checks and "
        "both child constructors. Squarefreeness excludes the signed "
        "nilpotent error branch. Child degree/height, inherited root laws, "
        "initialization acceptance and generated runtime contracts follow "
        "from computed arithmetic. Parent state, both children and lazy "
        "cubic potentials are charged without repeating a constructor. "
        "A6d.2c.2b adds 80 endpoints for complete whole-norm coefficient/sign "
        "construction. The actual second gcd excludes quadratic nilpotents "
        "under squarefreeness and selects proper factors or a computed checked "
        "inverse. Quotient-ring algebra derives both ordinate curve equations "
        "and distinctness without irreducibility or algebraic closure. Exact "
        "host negation/product arrays, all root validation and both constructor "
        "costs retain actual state and cubic potentials. CSharp performs its "
        "explicit square check; Python retains both eager child checks. "
        "Same-modulus normalization and raw-width room are derived from "
        "generated construction. Actual computed branch reports supply "
        "accepted initialized children and complete local work, without a "
        "proposed inverse, successful split or assumed branch cost. This "
        "closes A6d.2c.2; complete retry-tree work remains open in A6d.2c.3. "
        "A6d.2c.3a adds 53 endpoints for retained recursive-visit contracts, "
        "derived failed payloads and work, exact eager/lazy stored-root "
        "transport, geometric validity over extension fields, and actual "
        "computed child weight conservation and rank decrease. A partial "
        "retry-tree theorem retains created but unvisited siblings and "
        "abandoned parent potentials, proves exact binary size and weight "
        "bounds, and telescopes complete reached work. Its local-law and "
        "uniform-envelope premises are explicit in that generic theorem. "
        "A6d.2c.3b adds 75 endpoints and instantiates its local laws with "
        "the actual well-founded recursive evaluator. Reached failures "
        "determine computed proper/whole reports; child domain, rank, weight "
        "and extension-field coverage are derived. Retained visits and both "
        "constructors compose without a supplied successful split or cost "
        "callback. The generated partial tree includes waiting siblings and "
        "abandoned parents; complete work is bounded by its actual computed "
        "visited budgets. Source-order decoding, short circuit and scalar "
        "agreement have explicit bit-length/control prices. Retained leaf "
        "geometry gives unique exact trace recovery; the actual recursive "
        "answer equals either established source backend under the stated "
        "mathematical torsion/Frobenius premises. A6d.2c.3c.1-2 add 58 "
        "endpoints deriving a common arithmetic envelope across degree/host "
        "shapes, including the degree-96 dispatch switch, both split kinds, "
        "signs, constructors and inherited-root width. A finite maximum "
        "introduces no extra degree factor and leaves no supplied descendant "
        "cost bound. The once-only first checks/trace consume their exact "
        "reached state and splice computed children into the source-order "
        "controller. Raw normalization and initialization are paid once, "
        "all stopped/abandoned state remains charged, and geometric exact "
        "trace correctness extends through that initial entry. Complete native "
        "retry validation is recorded separately in "
        "schoof-retry-work-checks.json; this theorem-only audit does not "
        "assert native compiler/ABI correctness. A6d.2d.1 adds 43 endpoints "
        "for arbitrary accumulated-input manual inverse costs, every CRT "
        "temporary, generated residue-list success/rejection costs and "
        "exact computed-inverse source erasure. Range-checked costs depend "
        "only on the actual modulus list. Width rejection, signed centering "
        "and final interval checks compose through exact recovery. Manual "
        "integer Newton work is cubic in input bit size for both source "
        "starts, including shifted initialization and the stopping round. "
        "No externally supplied inverse or per-step cost is required. "
        "A6d.2d.2 adds 48 endpoints for the total gcd degree/length bridge, "
        "literal cubic construction and standalone Frobenius power, "
        "ordinary normalized subtraction, native cubic-first plain gcd "
        "and exact trace parity. Empty differences remain in domain. All "
        "arrays and width/height bounds are generated, terminal monic "
        "normalization and the final unused power square are charged, "
        "and host arrays/results agree. Raw signed discriminant work "
        "uses explicit repeated products; post-primality guard acceptance "
        "is equivalent to the accepted field-size/ellipticity domain. "
        "Accepted guards derive their ellipticity instance, rejected "
        "guards skip polynomial work, and both outcomes have a composed "
        "budget. Primality-predicate and search prices remain separate "
        "outer-counter/parameter components; no platform power-library "
        "implementation or probabilistic primality soundness is asserted. "
        "A6d.2d.3a adds 41 endpoints for the actual fresh-factory "
        "preparation in both hosts, exact canonical coefficient arrays "
        "and degree, computed monic construction and complete initial "
        "domain. Smoothness and the actual prime derive squarefreeness, "
        "cubic coprimality and Frobenius geometry. Every generated retry "
        "composes with preparation and construction to return the actual "
        "trace residue with complete arithmetic work. Supplied-prime "
        "collection derives every residue/range and retains all paid "
        "potentials; computed CRT recovery has a budget using only the "
        "selected prime list, curve input height and interval widths. "
        "The division-free alternative and source-result erasure agree. "
        "A6d.2d.3b composes actual stopping controls, characteristic skips, "
        "fixed-capacity prefix reads, the last unused normal prime advance, "
        "all source root-call policies, interleaved generated two/odd "
        "residues and manual CRT, callbacks before inverse attempts, "
        "final trace checks and order arithmetic. The once-only signed "
        "curve guard derives its own ellipticity instance; rejected calls "
        "skip roots and residues. The complete counter returns the actual "
        "curve cardinality on a certified prime candidate stream with "
        "a sufficiently wide product. Its core work and retained potential "
        "have a derived bound with no supplied answer or residue. "
        "Normal Python isqrt remains a library reference with a checked "
        "manual replacement. Field-predicate, prefix-preparation, prime-search "
        "and arbitrary callback bodies are explicit external fees. "
        "Their parameter bounds, SEA controller/fallback composition "
        "and the supported asymptotic remain separate open exits. "
        "These remain "
        "pure arithmetic/group claims; native compiler/ABI, protocol and "
        "probabilistic recovery claims remain outside this scope. "
        "A6d.2e.1a adds 71 endpoints for generated zero-skipping and "
        "unskipped signed accumulators, every partial-sum envelope, exact "
        "integer/composite-modulus coefficient reductions, truncated Cauchy "
        "products and their complete derived arithmetic/control allowances. "
        "Source row indices biject to the coefficient contributions; original "
        "input widths, zero skips, clipped rows, normalization and retained "
        "precision are explicit. The integer inverse-series coefficients "
        "have a derived geometric majorant and linear-in-precision binary "
        "height, including all partial sums. No already-computed coefficient "
        "bound is assumed. A6d.2e.1b adds 96 endpoints composing the actual "
        "binary-power and guarded unit-inverse loops. Reached heights and "
        "states are derived; integer power growth is linear in the exponent "
        "while modular heights remain fixed. Exact halving depth, omitted "
        "final square, clipped unskipped inverse products, guard rejection "
        "before initialization, complete generated work and formal "
        "power/two-sided inverse semantics compose. Budgets use only "
        "original inputs. A6d.2e.1c adds 73 endpoints for exact signed "
        "division and complete manual modular division over prime or "
        "composite moduli. Both Euclidean starts coincide after one step; "
        "the raw CSharp entry, actual signed coefficient/product, Python "
        "initial/final reductions and all unit/inexact rejection work are "
        "bounded. Integer and modular answers commute under an accepted "
        "exact division. The signed modulus guard and eager denominator "
        "prelude derive validity, first failure and complete paid-attempt "
        "bounds before series work. This closes the series-ring arithmetic "
        "gate. A6d.2e.2a adds 134 endpoints for exact pentagonal stopping, "
        "every repeated lower-index evaluation and final guard, all Euler "
        "prefix bounds and representable raw products. Distinct substitution "
        "schedules include the unused final advance and derived index/read "
        "bounds. Divisor-sum generation has a derived quartic coefficient "
        "envelope for every prefix, host-specific unreduced cube operands "
        "and complete generated work. The complete j-unit pipeline derives "
        "all reached heights and costs, accepts its actual raw-one inverse "
        "guard, agrees with formal quotient coefficients and returns identical "
        "canonical host arrays, including composite moduli. No computed output "
        "height is supplied. A6d.2e.2c.2a adds 59 Newton arithmetic "
        "kernel endpoints: literal zero-inclusive additions, original-input "
        "linear stage heights and raw prefix headroom, eager ascending "
        "division with exact first rejection/prefix costs and host agreement, "
        "composite-ring unit acceptance, every shifted source-order write "
        "and final index test, full prepared-product accumulation costs and "
        "every complete/partial row prefix. A6d.2e.2c.2b adds 83 complete "
        "Newton-loop endpoints: actual generated multiplication and source-order "
        "writes, derived reached histories and raw heights, unconditional "
        "stage/outer costs including eager rejection, exact triangular product "
        "and checked-prefix counts, source/native index domains, independent "
        "mathematical totals, integer divisibility and composite-unit recovery "
        "from norm recurrences, and complete host value/failure/count agreement. "
        "No successful runtime transcript is assumed. A6d.2e.2c.3 adds "
        "122 actual eta-input composition endpoints: source-order norm totals, "
        "actual weighted source and extracted caches, original-input heights, "
        "integral norm and polynomial recurrences, every retained positive "
        "residual, integer/composite-unit acceptance and exact canonical "
        "returned arrays. Both guarded core orders thread their computed "
        "caches and pay one computed j-basis preparation; complete accepted "
        "and rejected work has value-free original-parameter budgets. Actual "
        "CSharp/Python and cross-order arrays agree. This closes the complete "
        "Newton/extraction composition gate. A6d.2e.2d adds 142 whole-entry "
        "endpoints: manual primality, ordered lazy signed argument checks, "
        "eager denominator validation, cached core composition, exact final "
        "trim/copy/reversal and metadata. Original inputs alone bound all "
        "accepted and rejected arithmetic/control/container work. Validity "
        "and coefficient-ring classes are derived from the actual checks, "
        "without a second prime scan. Success is equivalent to valid arguments "
        "and unit denominators. Every returned low-first coefficient, integer "
        "norm or canonical composite-ring image, monicity and metadata field "
        "is proved, with exact host/order agreement. Native CSharp interpretation "
        "has an explicit original-input representability domain. The parent "
        "eta-generator correctness and cost gate is closed in 853 endpoints. "
        "A6d.2e.3a adds 148 scalar-partial endpoints: the actual signed "
        "one-remainder normalization, complete scalar square-and-multiply "
        "including the unused final square, unreduced falling-factor prefixes, "
        "both source monomial evaluation orders, actual sparse indices and "
        "every accumulation/control prefix. Whole raw-integer and generic "
        "scalar-field partials have original-input complete budgets, canonical "
        "returns and exact host/route equality. Iterated partial semantics "
        "holds over every commutative ring, including positive characteristic "
        "and orders beyond the degree. Actual returned eta data derives "
        "caller heights and dimensions from original validated parameters. "
        "All native increments, terminal cursors and selected subtractions "
        "fit explicit word bounds derived from original allocation inputs. "
        "The scalar-partial gate is closed. A6d.2e.3b.1 adds 73 scalar "
        "inverse/division and literal tangent-body endpoints. Every signed "
        "manual Euclidean state and unreduced temporary is derived; both "
        "modulus and nonunit rejection retain complete cubic inverse costs. "
        "Once-only sequential composition retains failed work and shares "
        "cached values without re-evaluation. All tangent bodies have "
        "complete original-input budgets, with both actual quotient divisions "
        "paid and zero/positive exponents separated. Their field meanings "
        "match the existing formal derivative calculus in all characteristics. "
        "The tangent quotient has exactly the original value-divisor unit "
        "domain, even at composite moduli; no extra tangent restriction is "
        "assumed. The scalar implementation instantiates every body contract. "
        "A6d.2e.3b.2a adds 95 generic quotient-adapter endpoints. Both "
        "actual reducer policies, constructor seed, signed constants, "
        "products, sums, subtraction, checked inverse/division and binary "
        "powers have complete original-input budgets and retained cache "
        "invariants, including rejection and unused final squares. Exact "
        "inverse-array agreement is proved in the whole quotient ring, "
        "including repeated factors and zero divisors. Operator meanings "
        "and canonical output domains follow from original monic input. "
        "A6d.2e.3b.2b adds 67 whole sparse-partial endpoints. Stateful "
        "once-only composition retains actual cache transitions and failed "
        "work. Every selected monomial pays both unreduced coefficient "
        "loops, both powers, the first product, subsequent embedding and "
        "immediate weighted accumulation in source order. Complete host "
        "guard prices, every prefix bound and guaranteed return derive "
        "from original inputs. The full mixed formal derivative identity "
        "holds over every commutative ring. Actual quotient and scalar "
        "tangent instances are proved, in the whole quotient ring and "
        "dual-number ring, with exact canonical host-result agreement. "
        "Accepted eta-generator inputs supply all coefficient/dimension "
        "bounds. A6d.2e.3b.2c.1 adds 52 generic target-program endpoints. "
        "The literal 122-call shared-register program has complete scalar "
        "and whole-quotient budgets from original inputs, retaining every "
        "attempted state and failed-division prefix. Proof-erased canonical "
        "carriers add no arithmetic or runtime guards. The pure program is "
        "definitionally equal to the established generic proposal formula. "
        "Checked inverses decode in the entire quotient ring, including "
        "nilpotents; fresh reciprocal initialization and eta-derived input "
        "bounds are included. A6d.2e.3b.2c.2 adds 78 regular target "
        "endpoints: literal preparation, scalar jets, signed finish, exact "
        "formal derivative and paper-result equality, retained failed work "
        "and eta-derived complete input budgets. A6d.2e.3b.2c.3a adds 53 "
        "classic raw-scalar endpoints: manual unreduced powers, static "
        "per-register original-input heights/prices, failed-prefix retention, "
        "both literal source schedules, complete regular and exceptional "
        "scalar stages, prime-field interpretation and accepted-eta input "
        "bounds. Syntax separation keeps all new source/audits and the "
        "isolated ClassicScalarPrograms query at 2048 MiB. A6d.2e.3b.2c.3b "
        "adds 68 bounded modular-root endpoints: complete repeated halving, "
        "manual powers, bounded nonresidue rejection/exhaustion, literal "
        "squaring search, shifted-exponent and unreduced triple updates, "
        "decreasing outer composition, original signed-input entry prices, "
        "integer/field correspondence and verified canonical returns. "
        "All new source/audits and the isolated ModularRootPrograms query "
        "use 2048 MiB. A further 135 endpoints close complete classic "
        "control cost and paper-formula correspondence. Once-only work, "
        "accepted eta-input bounds, manual sign ordering, checked native "
        "bit-length conversion, post-root totality and finite shared-register "
        "certificates include every failed/exhausted prefix. Both literal "
        "regular and exceptional schedules match their field formulas; "
        "actual sparse mixed derivatives match the paper convention. The "
        "whole returned API has the regular proposal or the exact nonsquare/ "
        "root-and-both-sign cases, with discriminant/j/sign identities on "
        "their stated domains. Sixteen core sources/audits and their control "
        "query use 2048 MiB; five paper bridges/audits and their isolated "
        "query use 3072 MiB after measured field-program exhaustion at "
        "2048 MiB. This closes the classic target and parent target-cost "
        "gates. Remaining Elkies work starts with coefficient/ODE/kernel "
        "construction/validation, signed selection and "
        "complete Elkies/SEA arithmetic and parameter/asymptotic gates remain "
        "open. No cryptographic distribution or protocol result is asserted. "
        "A6d.2e.2c.1 adds 96 endpoints for complete "
        "descending extraction: exact source degrees and update counts, "
        "linear per-degree input-derived heights, raw highest and canonical "
        "later pivots, every-prefix triangular refinement, finite-row "
        "acceptance iff polynomial representability over integers and "
        "composite rings, eager paid rejecting cells, all prior row work "
        "and no subsequent row processing, plus actual computed basis "
        "dimensions/heights and one-preparation complete cost. Both priced "
        "Newton loops and actual eta-input composition are closed. "
        "A6d.2e.2c adds 51 kernel endpoints: exact floor "
        "carries and native index safety, separately priced binary j-basis "
        "powers and formal coefficients over integer/composite rings, and "
        "saved-pivot extraction prefixes with complete single-degree costs "
        "and linear integer height increments. "
        "A6d.2e.2b adds 166 endpoints for the actual "
        "least-multiplier search and its complete paid guards, selected "
        "parameters, weights and native index/exponent domains. Euler "
        "quotient, unit, retained prefix and reciprocal guards, coefficients "
        "and full arithmetic costs are derived. Both retained sequential "
        "powers have exact stage counts and original-factor height/work "
        "schedules. Every ordinary/exceptional product, signed exponent, "
        "guard, index, unreduced row prefix and normalization is bounded "
        "and charged. The full generated matrix has original-input uniform "
        "bounds, linear-in-stage integer row heights and fixed modular "
        "heights. Its priced source recurrence retains the actual preceding "
        "arrays; it refines integral formal power-sum cells and both hosts "
        "return identical weighted rows, including composite moduli. "
        "The parent eta-generator gate is closed, including whole-generator "
        "and rejected-prefix composition. Remaining "
        "coefficient composition includes "
        "Elkies, Atkin and controller/fallback cost. "
        "The A2 arithmetic extension proves every canonical root occurs in "
        "the computed canonical/negative pair, including coincident zero; "
        "all signed-CRT branches have the same computed LCM period and "
        "sorted canonical natural representatives describe exactly the "
        "signed congruence set. Inclusive quotient intervals and their "
        "complete scalar fibers are exact. A computed finite group "
        "completion checks optional bounded proposals and uses the proved "
        "deterministic interval fallback without assuming optimizer success. "
        "Every release is canonical and satisfies its public observation; "
        "coverage of a lifted point and residue implies a return, with "
        "at most points.length times residues.length pair attempts. "
        "Canonical manual point lifts followed by actual negation equal "
        "the full finite coordinate fiber, without a supplied root-success "
        "certificate. Their computed composition with signed CRT returns "
        "the complete scalar sign class on exact-order bases. The full "
        "published scalar interval is instantiated, with the actual "
        "Montgomery-to-short conversion and both zero/positive public-check "
        "branches. Integer ladder validation and short-coordinate validation "
        "are equivalent on canonical candidate scalars. At most four pair "
        "attempts are needed for two narrowed residues, or 256 for all "
        "seven-factor signed representatives, with the exact quotient and "
        "886434-entry maximum bounded-search width. "
        "A6d.2e.3d.1 adds 70 endpoints for the complete public division-free "
        "Velu helper and its separate parent tuple check, including the 15 "
        "preceding row endpoints. Actual field/length/normalized-monic guards, "
        "conditional reads, derived original-input heights, rejected prefixes "
        "and complete costs are covered. Canonical integer results equal the "
        "Newton target literally in both hosts. The parent eagerly normalizes "
        "all three proposed coordinates before short-circuit comparison; its "
        "exact acceptance and field meaning are proved. Derivative/cubic gcds, "
        "two independent Bezout certificates, membership, signed recursion "
        "and complete Elkies/SEA costs remain open. "
        "A6d.2e.3d.1b-c adds 68 endpoints for complete derivative/cubic "
        "preparation and ordered monic-gcd screens, including raw signed "
        "kernel interiors, terminal monic scaling, all original-input costs, "
        "empty-derivative rejection and the exact skipped second-gcd prefix. "
        "Acceptance is equivalent to a square-free kernel coprime to the "
        "curve cubic; accepted roots have nonzero cubic value also in "
        "extension fields. Both hosts have identical algebraic acceptance. "
        "Both independent Bezout checks, fresh membership, signed recursion "
        "and complete validation/Elkies/SEA costs remain open. "
        "The complete checked-wrapper publication adds 371 endpoints "
        "across 62 selected sources: fresh membership, one-image preparation, "
        "full kernel and signed rows/scan, eager recursion, wrapper costs and "
        "signed eigenvalue/actual-trace meaning. Actual guards, normalization, "
        "constructor/cache domains, both-child execution and all rejected "
        "work are derived and paid from original inputs. Geometric point "
        "existence, executed membership and the retained scan prove a nonzero "
        "eigenvalue and actual trace lambda+p/lambda, without a generator, "
        "point/leaf selector, proposed trace or successful cost callback. "
        "This closes A6d.2e.3d. Complete parent Elkies 3e, Atkin, SEA "
        "controller/fallback, prime bounds and asymptotics remain open. "
        "No cryptographic distribution, protocol execution or physical resource claim.",
    }
    (ROOT / "docs/benchmarks/mathematics-first-proofs.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(f"PASS {len(expected)} exact mathematical endpoints; standard axioms only")


if __name__ == "__main__":
    entrypoint(main)
