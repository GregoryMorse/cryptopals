import SchoofCountReport59
import SchoofPublishedPrefix
import PrattField

set_option autoImplicit false

namespace Cryptopals.SchoofPublishedBudget59

open QuadraticTwistCount SchoofPreparedHost SchoofPrimeResidue
open SchoofGeneralSource SchoofAuxiliaryPrefix SchoofPrimeSearch SchoofCountReport59

abbrev field : Nat := SchoofPublishedPrefix.field

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa only [field, SchoofPublishedPrefix.field] using
    PrattField.published_field_prime_literal⟩

def primes : List Nat := [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59]

theorem auxiliary_indices (steps : List (Auxiliary field))
    (selected : auxiliaryPrefix field = some steps) :
    steps.map Auxiliary.ell = primes := by
  obtain ⟨values, final, returned, valid, _, _, _⟩ :=
    default_prefix_exists field (2 * field.sqrt + 2)
  have computed : selectPrefix field (2 * field.sqrt + 2)
      (Nat.size (2 * (2 * field.sqrt + 2))) 2 1 =
        some (primes, 961380175077106319535) :=
    SchoofPublishedPrefix.computed_prefix
  have valuesEq : values = primes :=
    congrArg Prod.fst (Option.some.inj (returned.symm.trans computed))
  obtain ⟨actual, converted, _, indices⟩ :=
    convert_prefix_correct field values 2 1 (by decide) valid
  have actualSelected : auxiliaryPrefix field = some actual := by
    simp [auxiliaryPrefix, returned, converted]
  have same := Option.some.inj (actualSelected.symm.trans selected)
  simpa only [same, valuesEq] using indices

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem concrete_budget :
    (primes.map attemptLimit).sum = 33456 ∧
      (primes.map (testLimit field)).sum = 15941068 := by
  decide +kernel

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
  [Algebra (ZMod field) K] [CharP K field]

/-- All four published smooth curves, and any other smooth curve over the
    same field, fit these concrete complete source-scan budgets. -/
theorem published_count_with_budget (backend : Backend) (a b : Int)
    [(shortCurve (a : ZMod field) (b : ZMod field)).IsElliptic] :
    ∃ receipts, countReport (K := K) backend field a b (by decide) =
        some ((Nat.card (shortCurve (a : ZMod field) (b : ZMod field)).Point : Int), receipts) ∧
      receipts.map Receipt.ell = primes ∧ receipts.length = 16 ∧
      (receipts.map Receipt.attempts).sum ≤ 33456 ∧
      (receipts.map Receipt.tests).sum ≤ 15941068 := by
  obtain ⟨receipts, returned, _, _, attempts, tests⟩ :=
    count_report_correct (K := K) backend field a b (by decide)
  obtain ⟨steps, selected, indices⟩ := returned_report_indices (K := K)
    backend field a b (by decide) _ receipts returned
  have exactIndices := indices.trans (auxiliary_indices steps selected)
  have attemptIndices :
      receipts.map (fun receipt => attemptLimit receipt.ell) = primes.map attemptLimit := by
    rw [← exactIndices, List.map_map]
    rfl
  have testIndices :
      receipts.map (fun receipt => testLimit field receipt.ell) =
        primes.map (testLimit field) := by
    rw [← exactIndices, List.map_map]
    rfl
  rw [attemptIndices, concrete_budget.1] at attempts
  rw [testIndices, concrete_budget.2] at tests
  have length := congrArg List.length exactIndices
  simp only [List.length_map] at length
  exact ⟨receipts, returned, exactIndices, by simpa [primes] using length,
    attempts, tests⟩

end Cryptopals.SchoofPublishedBudget59
