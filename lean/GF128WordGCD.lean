import GF128WordDivision

/-! Euclidean gcd over executable GF(2^128) coefficient lists. -/
namespace Cryptopals.GF128WordGCD

open Polynomial
open GF128WordPolynomial
open GF128WordDivision

set_option maxRecDepth 10000

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

/-- A verified division step preserves exactly the common polynomial divisors. -/
theorem divideWords_commonDivisors (left right : List Word)
    (rightNonempty : trimWords right ≠ []) (factor : Polynomial Field) :
    (factor ∣ denote left ∧ factor ∣ denote right) ↔
      (factor ∣ denote right ∧
        factor ∣ denote (divideWords left right rightNonempty).2) := by
  have identity := (divideWords_correct left right rightNonempty).1
  let quotient := (divideWords left right rightNonempty).1
  let remainder := (divideWords left right rightNonempty).2
  have product (rightDivides : factor ∣ denote right) :
      factor ∣ denote right * denote quotient :=
    rightDivides.trans (dvd_mul_right _ _)
  constructor
  · rintro ⟨leftDivides, rightDivides⟩
    refine ⟨rightDivides, ?_⟩
    have remainderEquation : denote remainder =
        denote left - denote right * denote quotient :=
      eq_sub_iff_add_eq.mpr identity
    rw [remainderEquation]
    exact dvd_sub leftDivides (product rightDivides)
  · rintro ⟨rightDivides, remainderDivides⟩
    refine ⟨?_, rightDivides⟩
    rw [← identity]
    exact dvd_add remainderDivides (product rightDivides)

/-- Bounded Euclid with the same (normalized) operand transition as the host
    implementations. The fuel is the initial right operand's list length. -/
def gcdLoop : Nat → List Word → List Word → List Word
  | 0, left, _ => trimWords left
  | fuel + 1, left, right =>
      if rightEmpty : trimWords right = [] then trimWords left
      else
        let result := divideWords left right rightEmpty
        gcdLoop fuel (trimWords right) result.2

theorem gcdLoop_commonDivisors (fuel : Nat) (left right : List Word)
    (rightBound : (trimWords right).length ≤ fuel) (factor : Polynomial Field) :
    factor ∣ denote (gcdLoop fuel left right) ↔
      factor ∣ denote left ∧ factor ∣ denote right := by
  induction fuel generalizing left right with
  | zero =>
      have rightEmpty : trimWords right = [] := by
        apply List.length_eq_zero_iff.mp
        omega
      have rightZero : denote right = 0 := by
        rw [← denote_trimWords, rightEmpty]
        rfl
      simp [gcdLoop, denote_trimWords, rightZero]
  | succ fuel inductionHypothesis =>
      by_cases rightEmpty : trimWords right = []
      · have rightZero : denote right = 0 := by
          rw [← denote_trimWords, rightEmpty]
          rfl
        simp [gcdLoop, rightEmpty, denote_trimWords, rightZero]
      · let remainder := (divideWords left right rightEmpty).2
        have remainderShort := (divideWords_correct left right rightEmpty).2
        have nextBound : (trimWords remainder).length ≤ fuel := by
          have canonical := (divideWords_canonical left right rightEmpty).2
          dsimp [remainder] at canonical ⊢
          rw [canonical]
          omega
        have recursive := inductionHypothesis (trimWords right) remainder nextBound
        have stepIff := divideWords_commonDivisors left right rightEmpty factor
        calc
          factor ∣ denote (gcdLoop (fuel + 1) left right) ↔
              factor ∣ denote (trimWords right) ∧ factor ∣ denote remainder := by
                rw [gcdLoop, dite_eq_right rightEmpty]
                exact recursive
          _ ↔ factor ∣ denote right ∧ factor ∣ denote remainder := by
            rw [denote_trimWords]
          _ ↔ factor ∣ denote left ∧ factor ∣ denote right := stepIff.symm

theorem gcdLoop_canonical (fuel : Nat) (left right : List Word) :
    trimWords (gcdLoop fuel left right) = gcdLoop fuel left right := by
  induction fuel generalizing left right with
  | zero => exact trimWords_idempotent left
  | succ fuel inductionHypothesis =>
      by_cases rightEmpty : trimWords right = []
      · simpa [gcdLoop, rightEmpty] using trimWords_idempotent left
      · rw [gcdLoop, dite_eq_right rightEmpty]
        exact inductionHypothesis _ _

def gcdWords (left right : List Word) : List Word :=
  gcdLoop (trimWords right).length left right

theorem gcdWords_canonical (left right : List Word) :
    trimWords (gcdWords left right) = gcdWords left right :=
  gcdLoop_canonical _ _ _

/-- The executable Euclidean result has the full greatest-common-divisor
    divisibility property, without choosing a scalar normalization yet. -/
theorem gcdWords_universal (left right : List Word) :
    let result := denote (gcdWords left right)
    result ∣ denote left ∧ result ∣ denote right ∧
      ∀ factor : Polynomial Field,
        factor ∣ denote left → factor ∣ denote right → factor ∣ result := by
  let result := denote (gcdWords left right)
  have common (factor : Polynomial Field) :
      factor ∣ result ↔ factor ∣ denote left ∧ factor ∣ denote right :=
    gcdLoop_commonDivisors (trimWords right).length left right le_rfl factor
  have self := (common result).mp dvd_rfl
  refine ⟨self.1, self.2, ?_⟩
  intro factor leftDivides rightDivides
  exact (common factor).mpr ⟨leftDivides, rightDivides⟩

/-- Divide every coefficient by the nonzero top coefficient; zero stays zero. -/
def monicWords (value : List Word) : List Word :=
  let normalized := trimWords value
  if empty : normalized = [] then []
  else trimWords (scaleWords (GF128Power.inverseWord (normalized.getLast empty)) normalized)

theorem monicWords_canonical (value : List Word) :
    trimWords (monicWords value) = monicWords value := by
  by_cases empty : trimWords value = []
  · simp [monicWords, empty, trimWords]
  · simp [monicWords, empty, trimWords_idempotent]

theorem monicWords_zero (value : List Word) (empty : trimWords value = []) :
    monicWords value = [] := by
  simp [monicWords, empty]

theorem monicWords_refines (value : List Word)
    (nonempty : trimWords value ≠ []) :
    denote (monicWords value) =
      C (GF128Rabin.wordToField
        (GF128Power.inverseWord ((trimWords value).getLast nonempty))) * denote value := by
  simp only [monicWords, dite_eq_right nonempty, denote_trimWords, denote_scaleWords]

theorem canonical_leadingCoeff_getLast (value : List Word)
    (canonical : trimWords value = value) (nonempty : value ≠ []) :
    (denote value).leadingCoeff =
      GF128Rabin.wordToField (value.getLast nonempty) := by
  have topNonzero := canonical_getLast_nonzero value canonical nonempty
  have decomposition := List.dropLast_append_getLast nonempty
  calc
    (denote value).leadingCoeff =
        (denote (value.dropLast ++ [value.getLast nonempty])).leadingCoeff := by
          rw [decomposition]
    _ = GF128Rabin.wordToField (value.getLast nonempty) :=
      leadingCoeff_denote_top _ _ topNonzero

theorem monicWords_is_monic (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (denote (monicWords value)).Monic := by
  let normalized := trimWords value
  let top := normalized.getLast nonempty
  have topNonzero : top ≠ 0 :=
    canonical_getLast_nonzero normalized (trimWords_idempotent value) nonempty
  have mappedNonzero : GF128Rabin.wordToField top ≠ 0 := by
    intro zero
    exact topNonzero ((GF128Rabin.wordToField_eq_zero_iff top).mp zero)
  have inverseNonzero : GF128Rabin.wordToField (GF128Power.inverseWord top) ≠ 0 := by
    rw [GF128Power.inverseWord_refines_field top topNonzero]
    exact inv_ne_zero mappedNonzero
  change (denote (monicWords value)).leadingCoeff = 1
  rw [monicWords_refines value nonempty]
  rw [← denote_trimWords value]
  rw [leadingCoeff_C_mul_of_isUnit
    (isUnit_iff_ne_zero.mpr inverseNonzero) (denote normalized)]
  rw [canonical_leadingCoeff_getLast normalized
    (trimWords_idempotent value) nonempty]
  rw [GF128Power.inverseWord_refines_field top topNonzero]
  exact inv_mul_cancel₀ mappedNonzero

theorem monicWords_associated (value : List Word)
    (nonempty : trimWords value ≠ []) :
    denote value ∣ denote (monicWords value) ∧
      denote (monicWords value) ∣ denote value := by
  let top := (trimWords value).getLast nonempty
  have topNonzero : top ≠ 0 :=
    canonical_getLast_nonzero (trimWords value) (trimWords_idempotent value) nonempty
  have mappedNonzero : GF128Rabin.wordToField top ≠ 0 := by
    intro zero
    exact topNonzero ((GF128Rabin.wordToField_eq_zero_iff top).mp zero)
  have scaled := monicWords_refines value nonempty
  have recovered : C (GF128Rabin.wordToField top) * denote (monicWords value) =
      denote value := by
    rw [scaled, GF128Power.inverseWord_refines_field top topNonzero]
    calc
      C (GF128Rabin.wordToField top) *
          (C (GF128Rabin.wordToField top)⁻¹ * denote value) =
          C (GF128Rabin.wordToField top * (GF128Rabin.wordToField top)⁻¹) *
            denote value := by rw [← mul_assoc, ← map_mul]
      _ = denote value := by rw [mul_inv_cancel₀ mappedNonzero, map_one, one_mul]
  constructor
  · rw [scaled]
    exact dvd_mul_left _ _
  · rw [← recovered]
    exact dvd_mul_left _ _

theorem monicWords_commonDivisors (value : List Word)
    (nonempty : trimWords value ≠ []) (factor : Polynomial Field) :
    factor ∣ denote (monicWords value) ↔ factor ∣ denote value := by
  obtain ⟨forward, backward⟩ := monicWords_associated value nonempty
  exact ⟨fun h => h.trans backward, fun h => h.trans forward⟩

theorem monicWords_divisibility (value : List Word) (factor : Polynomial Field) :
    factor ∣ denote (monicWords value) ↔ factor ∣ denote value := by
  by_cases empty : trimWords value = []
  · have zero : denote value = 0 := by
      rw [← denote_trimWords, empty]
      rfl
    simp [monicWords_zero value empty, zero, denote]
  · exact monicWords_commonDivisors value empty factor

def monicGcdWords (left right : List Word) : List Word :=
  monicWords (gcdWords left right)

theorem monicGcdWords_canonical (left right : List Word) :
    trimWords (monicGcdWords left right) = monicGcdWords left right :=
  monicWords_canonical _

theorem monicGcdWords_is_monic (left right : List Word)
    (nonempty : monicGcdWords left right ≠ []) :
    (denote (monicGcdWords left right)).Monic := by
  by_cases zero : trimWords (gcdWords left right) = []
  · exact False.elim (nonempty (by simp [monicGcdWords, monicWords_zero _ zero]))
  · exact monicWords_is_monic _ zero

/-- The same monic gcd contract returned by the Python/C# implementations. -/
theorem monicGcdWords_universal (left right : List Word) :
    let result := denote (monicGcdWords left right)
    result ∣ denote left ∧ result ∣ denote right ∧
      ∀ factor : Polynomial Field,
        factor ∣ denote left → factor ∣ denote right → factor ∣ result := by
  let result := denote (monicGcdWords left right)
  have common (factor : Polynomial Field) :
      factor ∣ result ↔ factor ∣ denote left ∧ factor ∣ denote right :=
    (monicWords_divisibility (gcdWords left right) factor).trans
      (gcdLoop_commonDivisors (trimWords right).length left right le_rfl factor)
  have self := (common result).mp dvd_rfl
  refine ⟨self.1, self.2, ?_⟩
  intro factor leftDivides rightDivides
  exact (common factor).mpr ⟨leftDivides, rightDivides⟩

theorem monicGcdWords_nonempty_of_left (left right : List Word)
    (leftNonempty : trimWords left ≠ []) :
    monicGcdWords left right ≠ [] := by
  have leftNonzero : denote left ≠ 0 := by
    intro zero
    have top := canonical_leadingCoeff_nonzero left leftNonempty
    exact top (by rw [denote_trimWords, zero, leadingCoeff_zero])
  intro empty
  have divides := (monicGcdWords_universal left right).1
  rw [empty] at divides
  exact leftNonzero (zero_dvd_iff.mp (by simpa [denote] using divides))

theorem monicGcdWords_trim_nonempty_of_left (left right : List Word)
    (leftNonempty : trimWords left ≠ []) :
    trimWords (monicGcdWords left right) ≠ [] := by
  rw [monicGcdWords_canonical]
  exact monicGcdWords_nonempty_of_left left right leftNonempty

end Cryptopals.GF128WordGCD
