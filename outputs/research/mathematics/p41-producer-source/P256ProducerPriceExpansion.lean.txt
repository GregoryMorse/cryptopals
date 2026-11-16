import P256ProducerRecoveryWork
import P256ScalarWork
import P256ControllerControlMeter

set_option autoImplicit false

/-! Expanded arithmetic-call prices. Manual point kernels, projective
comparison and representative preparation are named complete finite
kernels on the stated P-256 domains. Word instructions/copies have their
independent literal source counts. This is not a CPU-cycle/bit-cost claim. -/
namespace Cryptopals.P256ProducerPriceExpansion

open P256ProducerMeter P256ProducerRecoveryWork P256ManualXObservation P256CurveParameters

def prices (doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
    alignmentPrice labelPrice entropyPrice replyPrice : Nat) : Prices where
  seedReadAndRange := entropyPrice + 4 * integerPrice
  manualScalar := 256 * (doublePrice + addPrice + 8 * integerPrice)
  pointEncoding := 6 * integerPrice
  rawScalar := P256ScalarWork.instructionBudget * instructionPrice
  rawTableCopies := 192 * copyPrice
  rawApiBoundary := 128 * integerPrice + 28 * copyPrice
  referenceReduction := 2 * integerPrice
  projectiveComparison := comparisonPrice
  representativePreparation := alignmentPrice
  labelStorage := labelPrice
  candidateFiltering := 2048 * integerPrice
  externalReply := replyPrice

theorem literal_raw_price (doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
    alignmentPrice labelPrice entropyPrice replyPrice : Nat) :
    (prices doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
      alignmentPrice labelPrice entropyPrice replyPrice).rawScalar = 557180 * instructionPrice := by
  simp only [prices, P256ScalarWork.exact_instruction_budget]

theorem manual_scalar_price_bound (p : Nat) (a : Int) (base : Option (Nat × Nat))
    (scalar : Nat) (point : IntegerJacobianArithmetic.Point)
    (doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
      alignmentPrice labelPrice entropyPrice replyPrice : Nat) :
    IntegerJacobianScalarMeter.work doublePrice addPrice
      (IntegerJacobianScalarMeter.run p a base 256 scalar point) ≤
        (prices doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
          alignmentPrice labelPrice entropyPrice replyPrice).manualScalar :=
  (IntegerJacobianScalarMeter.fixed_256_work p a base scalar point doublePrice addPrice).trans
    (Nat.mul_le_mul_left 256 (by omega))

theorem expanded_attempt_price (doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
    alignmentPrice labelPrice entropyPrice replyPrice : Nat) :
    attemptPrice (prices doublePrice addPrice integerPrice instructionPrice copyPrice comparisonPrice
      alignmentPrice labelPrice entropyPrice replyPrice) =
      entropyPrice + 4 * integerPrice + 2048 * integerPrice + 256 * (doublePrice + addPrice + 8 * integerPrice) + 6 * integerPrice +
        3432 * (557180 * instructionPrice + 192 * copyPrice + (128 * integerPrice + 28 * copyPrice) + 2 * integerPrice +
          256 * (doublePrice + addPrice + 8 * integerPrice) + 6 * integerPrice + comparisonPrice) +
        3432 * alignmentPrice + 33 * labelPrice + replyPrice := by
  simp only [attemptPrice, prices, P256ScalarWork.exact_instruction_budget]

def publicPrice (doublePrice addPrice integerPrice comparisonPrice : Nat) : Nat :=
  256 * (doublePrice + addPrice + 8 * integerPrice) + comparisonPrice + 8 * integerPrice

def edgeWindowChecks : Nat := 33 * 53 * 2 * 2 * 64

theorem finite_controller_window_checks : edgeWindowChecks = 447744 := by decide

def controllerPrice (windowPrice integerPrice : Nat) : Nat :=
  edgeWindowChecks * windowPrice + 32768 * integerPrice

theorem linear_budget_price (mode : Mode) (cost : Prices) (seeds : Seeds) (reply : Reply)
    (block : Nat) (point : curve.Point) (publicCost controllerCost setupCost : Nat) :
    totalWork mode cost seeds reply (block * 140) point publicCost controllerCost setupCost ≤
      block * (7280 * attemptPrice cost) + 1717 * publicCost + 52 * controllerCost + setupCost := by
  have bound := complete_work_bound mode cost seeds reply (block * 140) point publicCost controllerCost setupCost
  calc
    _ ≤ (52 * (block * 140)) * attemptPrice cost + 1717 * publicCost + 52 * controllerCost + setupCost := bound
    _ = _ := by ring

theorem raw_instruction_call_budget (budget attempts comparisons : Nat)
    (attemptBound : attempts ≤ 52 * budget) (comparisonBound : comparisons ≤ 3432 * attempts) :
    comparisons * P256ScalarWork.instructionBudget ≤ 3432 * (52 * budget) * 557180 := by
  rw [P256ScalarWork.exact_instruction_budget]
  nlinarith

theorem raw_table_copy_budget (budget attempts comparisons : Nat)
    (attemptBound : attempts ≤ 52 * budget) (comparisonBound : comparisons ≤ 3432 * attempts) :
    comparisons * 192 ≤ 3432 * (52 * budget) * 192 := by nlinarith

end Cryptopals.P256ProducerPriceExpansion
