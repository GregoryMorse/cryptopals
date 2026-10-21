import SchoofIntBridge
import Mathlib.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Degree

/-! Degree and array-length certificates for odd Schoof division polynomials.
    This is conditional on the tagged source recurrence representing the
    classical division polynomial, a bridge proved separately for the
    modeled recurrence. -/
namespace Cryptopals.SchoofOddDegree

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

theorem odd_classical_degree (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell)
    (primeToField : (ell : ZMod p) ≠ 0) :
    ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)).natDegree =
      (ell ^ 2 - 1) / 2 := by
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  simpa [Int.natAbs_natCast, notEven] using
    (WeierstrassCurve.natDegree_preΨ
      (W := shortCurve (a : ZMod p) (b : ZMod p))
      (n := (ell : ℤ)) (by exact_mod_cast primeToField))

/-- The host's `ell == field` skip is precisely enough to make an auxiliary
    prime a nonzero scalar in the prime field. -/
theorem auxiliary_prime_nonzero (p ell : Nat) [Fact (Nat.Prime p)]
    (auxiliaryPrime : Nat.Prime ell) (different : ell ≠ p) :
    (ell : ZMod p) ≠ 0 := by
  intro zero
  have divides : p ∣ ell := (ZMod.natCast_eq_zero_iff ell p).mp zero
  exact different ((Nat.prime_dvd_prime_iff_eq (Fact.out : Nat.Prime p)
    auxiliaryPrime).mp divides).symm

theorem source_odd_degree (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ)) :
    source.usesY = false ∧
      (fromCoefficients (castCoefficients p source.coefficient)).natDegree =
        (ell ^ 2 - 1) / 2 := by
  have notEven : ¬ Even (ell : ℤ) := by
    obtain ⟨k, hk⟩ := odd
    intro even
    obtain ⟨j, hj⟩ := even
    omega
  have tagged : castTagged p source =
      ⟨(shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ), false⟩ := by
    simpa [classicalTagged, notEven] using represents
  have coefficient := congrArg Tagged.coefficient tagged
  have parity := congrArg Tagged.usesY tagged
  have polynomial :
      fromCoefficients (castCoefficients p source.coefficient) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ) := by
    simpa [castTagged] using coefficient
  constructor
  · simpa [castTagged] using parity
  · rw [polynomial]
    exact odd_classical_degree p a b ell odd primeToField

theorem source_odd_normalized_length (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell)
    (large : 2 < ell) (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ)) :
    source.usesY = false ∧
      (normalizeFieldArray p source.coefficient).length =
        (ell ^ 2 - 1) / 2 + 1 := by
  obtain ⟨parity, degree⟩ :=
    source_odd_degree p a b ell odd primeToField source represents
  have positive : 0 < (ell ^ 2 - 1) / 2 := by
    have lower : 3 ≤ ell := by omega
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have notEmpty : normalizeFieldArray p source.coefficient ≠ [] := by
    intro empty
    have zero := (normalizeFieldArray_eq_nil_iff_polynomial_zero p
      source.coefficient).mp empty
    rw [zero] at degree
    simp at degree
    omega
  have normalizedDegree := normalizeFieldArray_natDegree p
    source.coefficient notEmpty
  rw [normalizeFieldArray_polynomial] at normalizedDegree
  rw [degree] at normalizedDegree
  exact ⟨parity, by omega⟩

/-- The two literal length/leading-cell guards used before entering the odd
    torsion component follow from the exact normalized array size. -/
theorem source_odd_host_degree_guards (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (odd : Odd ell)
    (large : 2 < ell) (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ)) :
    let normalized := normalizeFieldArray p source.coefficient
    1 < normalized.length ∧
      ∀ nonempty : normalized ≠ [],
        ((normalized.getLast nonempty : Int) : ZMod p) ≠ 0 := by
  have size := (source_odd_normalized_length p a b ell odd large
    primeToField source represents).2
  have lower : 3 ≤ ell := by omega
  have square : 9 ≤ ell ^ 2 := by nlinarith
  have long : 1 < (normalizeFieldArray p source.coefficient).length := by
    omega
  refine ⟨long, ?_⟩
  intro nonempty
  exact normalizeFieldArray_lead_nonzero p source.coefficient nonempty

/-- All odd host degree guards follow uniformly from the base cases and
    recurrence equations of one tagged integer-array sequence. The even
    equation includes its checked division by the curve cubic and by two. -/
theorem recurrence_odd_host_degree_guards (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (psi : ℤ → Tagged (List Int))
    (half : Polynomial (ZMod p))
    (twoHalf : (2 : Polynomial (ZMod p)) * half = 1)
    (baseOne : castTagged p (psi 1) = ⟨1, false⟩)
    (baseTwo : castTagged p (psi 2) = ⟨2, true⟩)
    (baseThree : castTagged p (psi 3) =
      ⟨hostPsi3 (a : ZMod p) (b : ZMod p), false⟩)
    (baseFour : castTagged p (psi 4) =
      ⟨4 * hostPsi4Core (a : ZMod p) (b : ZMod p), true⟩)
    (oddRule : ∀ m : ℕ, 2 ≤ m →
      castTagged p (psi (2 * (m : ℤ) + 1)) =
        hostOddStep (a : ZMod p) (b : ZMod p)
          (fun n => castTagged p (psi n)) m)
    (evenRule : ∀ m : ℕ, 3 ≤ m →
      castTagged p (psi (2 * (m : ℤ))) =
        hostEvenStep (a : ZMod p) (b : ZMod p) half
          (fun n => castTagged p (psi n)) m)
    (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0) :
    let normalized := normalizeFieldArray p (psi (ell : ℤ)).coefficient
    1 < normalized.length ∧
      ∀ nonempty : normalized ≠ [],
        ((normalized.getLast nonempty : Int) : ZMod p) ≠ 0 := by
  have representation := hostRecurrence_unique (a : ZMod p) (b : ZMod p)
    half twoHalf (fun n => castTagged p (psi n))
    baseOne baseTwo baseThree baseFour oddRule evenRule
    ell (by omega)
  exact source_odd_host_degree_guards p a b ell odd large primeToField
    (psi (ell : ℤ)) representation

end Cryptopals.SchoofOddDegree
