import SchoofOddDegree
import SchoofInverseBridge
import SchoofComponentSplit

/-! The odd-division-polynomial cubic-unit check follows from the source
    recurrence, nonsingularity, and the checked extended-Euclid loop. -/
namespace Cryptopals.SchoofOddCubicCheck

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofComponentSplit
open Polynomial

theorem source_odd_cubic_unit_gcd (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial value : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (valueRepresentation :
      fromCoefficients (castCoefficients p value) =
        cubic (a : ZMod p) (b : ZMod p)) :
    sourceMonicGcd p value (initial ++ [1]) = [1] := by
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  have sourcePolynomial :
      fromCoefficients (castCoefficients p source.coefficient) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ' ell := by
    have coefficient := congrArg Tagged.coefficient represents
    simpa [castTagged, classicalTagged, notEven,
      WeierstrassCurve.preΨ_ofNat] using coefficient
  have coprime : IsCoprime
      (fromCoefficients (castCoefficients p source.coefficient))
      (fromCoefficients (castCoefficients p value)) := by
    rw [sourcePolynomial, valueRepresentation]
    exact (cubic_odd_prePsi_isCoprime (a : ZMod p) (b : ZMod p)
      nonsingular ell odd).symm
  have scalarUnit : IsUnit (C scalar : Polynomial (ZMod p)) :=
    Polynomial.isUnit_C.mpr (isUnit_iff_ne_zero.mpr scalarNonzero)
  have normalizedCoprime : IsCoprime
      (fromCoefficients (castCoefficients p (initial ++ [1])))
      (fromCoefficients (castCoefficients p value)) := by
    rw [modulusRepresentation]
    exact (isCoprime_mul_unit_right_left scalarUnit _ _).2 coprime
  exact sourceMonicGcd_eq_one_of_gcd_isUnit p value (initial ++ [1])
    (EuclideanDomain.gcd_isUnit_iff.mpr normalizedCoprime)

/-- A monic normalization of the represented odd polynomial cannot be a
    constant modulus: its degree is fixed by the division-polynomial index. -/
theorem source_odd_monic_positive (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial : List Int) (scalar : ZMod p) (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar) :
    0 < initial.length := by
  have degree := (SchoofOddDegree.source_odd_degree p a b ell odd
    primeToField source represents).2
  have positive : 0 < (ell ^ 2 - 1) / 2 := by
    have lower : 3 ≤ ell := by omega
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have rawNonzero :
      fromCoefficients (castCoefficients p source.coefficient) ≠ 0 := by
    intro zero
    rw [zero] at degree
    simp at degree
    omega
  have scalarPolyNonzero : (C scalar : Polynomial (ZMod p)) ≠ 0 :=
    Polynomial.C_ne_zero.mpr scalarNonzero
  have scaledDegree :
      (fromCoefficients (castCoefficients p source.coefficient) *
        C scalar).natDegree =
      (fromCoefficients (castCoefficients p source.coefficient)).natDegree := by
    rw [Polynomial.natDegree_mul rawNonzero scalarPolyNonzero]
    simp
  have monicDegree := (normalized_modulus_isMonicOfDegree p initial 1 1
    (by simp)).natDegree_eq
  rw [normalized_polynomial_is_scaled] at monicDegree
  simp only [Int.cast_one, map_one, _root_.mul_one] at monicDegree
  rw [modulusRepresentation, scaledDegree, degree] at monicDegree
  omega

/-- For a positive-degree monic odd torsion factor, the complete modeled
    Python/C# cubic inverse route reaches both literal host checks. -/
theorem source_odd_cubic_inverse_checked (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial value : List Int) (scalar : ZMod p)
    (large : 2 < ell) (primeToField : (ell : ZMod p) ≠ 0)
    (modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (valueRepresentation :
      fromCoefficients (castCoefficients p value) =
        cubic (a : ZMod p) (b : ZMod p)) :
    ∃ finalC lead inverseLead,
      manualInverseInt p lead = some inverseLead ∧
      let scaled := multiplyIntegerLoops p finalC [inverseLead]
      let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
      let product := multiplyIntegerLoops p value result
      let check := sourceDivisionResult p initial product 1 1 (by simp)
      check.2 = [1] ∧
        sourceIntegerAdd p
          (multiplyIntegerLoops p check.1 (initial ++ [1])) check.2 = product := by
  have unit := source_odd_cubic_unit_gcd p a b nonsingular ell odd
    source represents initial value scalar scalarNonzero
    modulusRepresentation valueRepresentation
  have positive := source_odd_monic_positive p a b ell odd large
    primeToField source represents initial scalar scalarNonzero
    modulusRepresentation
  exact SchoofInverseBridge.source_inverse_mod_checked p initial value
    positive modulusCanonical valueCanonical unit

end Cryptopals.SchoofOddCubicCheck
