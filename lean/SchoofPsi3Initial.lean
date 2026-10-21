import SchoofCheckedDecision
import SchoofDerivativeCheck
import SchoofOddCubicCheck

/-! The actual low-first third-division-polynomial base array enters both
    modeled Python/C# initial inverse checks without an assumed derivative
    or cubic-unit certificate. -/
namespace Cryptopals.SchoofPsi3Initial

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofCheckedDecision
open Polynomial

private theorem trim_append_nonzero (values : List Int) (last : Int)
    (nonzero : last ≠ 0) :
    trimIntegerHighZeros (values ++ [last]) = values ++ [last] := by
  induction values with
  | nil => simp [trimIntegerHighZeros, nonzero]
  | cons head tail ih =>
      simp only [List.cons_append, trimIntegerHighZeros, ih]
      simp

theorem three_nonzero (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p) :
    (3 : ZMod p) ≠ 0 := by
  intro zero
  have divides : p ∣ 3 := (ZMod.natCast_eq_zero_iff 3 p).mp zero
  have bound : p ≤ 3 := Nat.le_of_dvd (by decide : 0 < 3) divides
  omega

/-- The host's manual inverse of the literal leading cell `3` normalizes
    the exact five-cell ψ₃ base to a canonical monic array. -/
theorem psi3_monic_array (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p) :
    ∃ inverse3 initial,
      manualInverseInt p 3 = some inverse3 ∧
      (3 : ZMod p) * (inverse3 : ZMod p) = 1 ∧
      normalizeIntegerCoefficients p
        [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1] ∧
      initial.length = 4 ∧
      normalizeFieldArray p (initial ++ [1]) = initial ++ [1] := by
  obtain ⟨inverse3, found, inverseLaw⟩ :=
    manualInverseInt_correct p (3 : Int)
      (by exact_mod_cast three_nonzero p large)
  let raw : List Int := [-a * a, 12 * b, 6 * a, 0, 3]
  let normalized := normalizeIntegerCoefficients p raw inverse3
  have lastOne : (3 * inverse3) % (p : Int) = 1 := by
    have equality : ((3 * inverse3 : Int) : ZMod p) = (1 : ZMod p) := by
      simpa only [Int.cast_mul] using inverseLaw
    have residues := (ZMod.intCast_eq_intCast_iff' (3 * inverse3) 1 p).mp
      (by simpa using equality)
    have oneResidue : (1 : Int) % (p : Int) = 1 := by
      have positive : 1 < (p : Int) := by exact_mod_cast (Fact.out : Nat.Prime p).one_lt
      exact Int.emod_eq_of_lt (by omega) positive
    simpa only [oneResidue] using residues
  let initial := normalized.dropLast
  have nonempty : normalized ≠ [] := by simp [normalized, raw, normalizeIntegerCoefficients]
  have last : normalized.getLast nonempty = 1 := by
    simpa [normalized, raw, normalizeIntegerCoefficients] using lastOne
  have decomposition : normalized = initial ++ [1] := by
    have h := List.dropLast_append_getLast nonempty
    simpa [initial, last] using h.symm
  have length : initial.length = 4 := by
    have size : normalized.length = 5 := by
      simp [normalized, raw, normalizeIntegerCoefficients]
    rw [decomposition] at size
    simp at size
    omega
  have reduced : ∀ cell ∈ normalized, cell % (p : Int) = cell := by
    intro cell member
    obtain ⟨coefficient, _, rfl⟩ := List.mem_map.mp
      (show cell ∈ raw.map (fun coefficient =>
        (coefficient * inverse3) % (p : Int)) from
        by simpa [normalized, normalizeIntegerCoefficients] using member)
    simp
  have reducedList : reduceIntegerCoefficients p normalized = normalized := by
    unfold reduceIntegerCoefficients
    calc
      normalized.map (fun cell => cell % (p : Int)) =
          normalized.map id := by
            apply List.map_congr_left
            intro cell member
            exact reduced cell member
      _ = normalized := by simp
  have canonical : normalizeFieldArray p normalized = normalized := by
    rw [normalizeFieldArray, reducedList]
    rw [decomposition, trim_append_nonzero]
    decide
  exact ⟨inverse3, initial, found, by simpa using inverseLaw,
    decomposition, length,
    by simpa [← decomposition] using canonical⟩

/-- The exact raw ψ₃ base and its monic normalization pass both modeled
    initial inverse routines. No derivative- or cubic-unit premise remains
    for this first odd auxiliary prime. -/
theorem psi3_initial_checks (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0) :
    ∃ inverse3 initial,
      manualInverseInt p 3 = some inverse3 ∧
      normalizeIntegerCoefficients p
        [-a * a, 12 * b, 6 * a, 0, 3] inverse3 = initial ++ [1] ∧
      initial.length = 4 ∧
      CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial (normalizeFieldArray p [b, a, 0, 1]) := by
  obtain ⟨inverse3, initial, found, inverseLaw, decomposition,
    length, canonical⟩ := psi3_monic_array p a b large
  let raw : List Int := [-a * a, 12 * b, 6 * a, 0, 3]
  let parent := fromCoefficients (castCoefficients p (initial ++ [1]))
  let rawPolynomial := fromCoefficients (castCoefficients p raw)
  have parentMeaning : parent = rawPolynomial * C (inverse3 : ZMod p) := by
    change fromCoefficients (castCoefficients p (initial ++ [1])) =
      fromCoefficients (castCoefficients p raw) * C (inverse3 : ZMod p)
    rw [← decomposition]
    exact normalized_polynomial_is_scaled p raw inverse3
  have scalarProduct :
      C (inverse3 : ZMod p) * C (3 : ZMod p) =
        (1 : Polynomial (ZMod p)) := by
    rw [← map_mul]
    rw [mul_comm (inverse3 : ZMod p) 3, inverseLaw, map_one]
  have parentDividesRaw : parent ∣ rawPolynomial := by
    refine ⟨C (3 : ZMod p), ?_⟩
    calc
      rawPolynomial = rawPolynomial * 1 := by ring
      _ = rawPolynomial *
          (C (inverse3 : ZMod p) * C (3 : ZMod p)) := by
            rw [scalarProduct]
      _ = parent * C (3 : ZMod p) := by rw [parentMeaning]; ring
  have rawSquarefree : Squarefree rawPolynomial :=
    integer_psi3_base_squarefree p a b large nonsingular
  have parentSquarefree : Squarefree parent :=
    rawSquarefree.squarefree_of_dvd parentDividesRaw
  have derivativeChecked : CheckedInverse p initial
      (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) :=
    SchoofDerivativeCheck.squarefree_derivative_inverse_checked p initial
      (by omega) canonical parentSquarefree
  have sourceRepresentation :
      castTagged p (Tagged.mk raw false) =
        classicalTagged (a : ZMod p) (b : ZMod p) 3 := by
    rw [classicalTagged_three]
    simpa [castTagged, raw] using integer_psi3_base p a b
  have cubicMeaning :
      fromCoefficients (castCoefficients p
        (normalizeFieldArray p [b, a, 0, 1])) =
        cubic (a : ZMod p) (b : ZMod p) := by
    rw [normalizeFieldArray_polynomial, shortCubic_coefficients]
  have cubicChecked : CheckedInverse p initial
      (normalizeFieldArray p [b, a, 0, 1]) := by
    exact SchoofOddCubicCheck.source_odd_cubic_inverse_checked p a b
      nonsingular 3 (by decide) (Tagged.mk raw false)
      sourceRepresentation initial (normalizeFieldArray p [b, a, 0, 1])
      (inverse3 : ZMod p) (by omega) (three_nonzero p large)
      canonical (normalizeFieldArray_idempotent p _)
      (by
        intro zero
        rw [zero, mul_zero] at inverseLaw
        exact one_ne_zero inverseLaw.symm)
      parentMeaning cubicMeaning
  exact ⟨inverse3, initial, found, decomposition, length,
    derivativeChecked, cubicChecked⟩

end Cryptopals.SchoofPsi3Initial
