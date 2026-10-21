import SEAComplexExceptionalEisenstein
import SEAComplexModularDiscriminantBridge
import SEAComplexCurveKernel
import Mathlib.Tactic

set_option autoImplicit false

/-! Both ordinary and exceptional quotient period pairs have the exact
normalized modular Eisenstein invariants. Mathlib's nonvanishing modular
discriminant therefore makes every indexed quotient cubic nonsingular. -/
namespace Cryptopals.SEAComplexAllDiscriminant

open SEAComplexAllQuotientPeriods
open SEAComplexQuotientPeriods
open SEAComplexExceptionalScale
open SEAComplexExceptionalEisenstein
open SEAComplexLatticeEisensteinBase
open SEAComplexModularDiscriminantBridge
open SEAComplexWeierstrassCurve
open SEAComplexCurveKernel

theorem quotientPeriodPair_modular_normalization (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    ∃ (z : UpperHalfPlane) (c : ℂ), c ≠ 0 ∧
      (quotientPeriodPair τ ell index).g₂ = 12 * c ^ 2 * ModularForm.E₄ z ∧
      (quotientPeriodPair τ ell index).g₃ = 8 * c ^ 3 * ModularForm.E₆ z := by
  have pi_nonzero : (Real.pi : ℂ) ≠ 0 := by
    exact_mod_cast Real.pi_ne_zero
  cases index with
  | none =>
      refine ⟨scaledExceptionalParameter τ ell,
        (ell : ℂ) ^ 2 * ((Real.pi : ℂ) ^ 2 / 3), ?_, ?_, ?_⟩
      · have ell_nonzero : (ell : ℂ) ≠ 0 := by
          exact_mod_cast (NeZero.ne ell)
        exact mul_ne_zero (pow_ne_zero _ ell_nonzero)
          (div_ne_zero (pow_ne_zero _ pi_nonzero) (by norm_num))
      · simpa [quotientPeriodPair] using exceptional_g₂_normalized τ ell
      · simpa [quotientPeriodPair] using exceptional_g₃_normalized τ ell
  | some r =>
      refine ⟨ordinaryParameter τ ell r, (Real.pi : ℂ) ^ 2 / 3,
        div_ne_zero (pow_ne_zero _ pi_nonzero) (by norm_num), ?_, ?_⟩
      · simpa [quotientPeriodPair] using
          base_g₂_normalized (ordinaryParameter τ ell r)
      · simpa [quotientPeriodPair] using
          base_g₃_normalized (ordinaryParameter τ ell r)

theorem quotientPeriodPair_discriminant_ne_zero (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0 := by
  obtain ⟨z, c, nonzero, g₂, g₃⟩ :=
    quotientPeriodPair_modular_normalization τ ell index
  exact periodPair_discriminant_ne_zero_of_normalization
    (quotientPeriodPair τ ell index) z c nonzero g₂ g₃

theorem quotientCurve_isElliptic (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    (quotientCurve τ ell index).IsElliptic :=
  quotientCurve_isElliptic_of_discriminant_ne_zero τ ell index
    (quotientPeriodPair_discriminant_ne_zero τ ell index)

theorem indexedCurveZeroFiber_card_unconditional (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Nat.card {q : SEAComplexLatticeIsogeny.ComplexTorus τ //
      indexedCurvePointMap τ ell prime index
        (quotientPeriodPair_discriminant_ne_zero τ ell index) q = .zero} = ell :=
  indexedCurveZeroFiber_card τ ell prime index
    (quotientPeriodPair_discriminant_ne_zero τ ell index)

/-- The actual source-to-quotient curve-point map, with nonsingularity
discharged for every prime cyclic quotient. -/
noncomputable def indexedEllipticPointMap (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    SEAComplexLatticeIsogeny.ComplexTorus τ →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) :=
  indexedCurvePointMap τ ell prime index
    (quotientPeriodPair_discriminant_ne_zero τ ell index)

theorem indexedEllipticPointMap_eq_zero_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : SEAComplexLatticeIsogeny.ComplexTorus τ) :
    indexedEllipticPointMap τ ell prime index q = .zero ↔
      q ∈ analyticSubgroup τ ell prime index := by
  simpa only [indexedEllipticPointMap,
    analyticSubgroup_eq_indexedTorusKernel] using
    indexedCurvePointMap_eq_zero_iff τ ell prime index
      (quotientPeriodPair_discriminant_ne_zero τ ell index) q

theorem indexedEllipticPointMap_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : SEAComplexLatticeIsogeny.ComplexTorus τ) :
    indexedEllipticPointMap τ ell prime index (-q) =
      -indexedEllipticPointMap τ ell prime index q := by
  exact indexedCurvePointMap_neg τ ell prime index
    (quotientPeriodPair_discriminant_ne_zero τ ell index) q

theorem indexedEllipticPointMap_zeroFiber_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Nat.card {q : SEAComplexLatticeIsogeny.ComplexTorus τ //
      indexedEllipticPointMap τ ell prime index q = .zero} = ell :=
  indexedCurveZeroFiber_card_unconditional τ ell prime index

/-- The curve-point map is constant on every coset of the proved cyclic
kernel, independently of the still-open arbitrary-point addition theorem. -/
theorem indexedEllipticPointMap_add_kernel (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q k : SEAComplexLatticeIsogeny.ComplexTorus τ)
    (hk : k ∈ analyticSubgroup τ ell prime index) :
    indexedEllipticPointMap τ ell prime index (q + k) =
      indexedEllipticPointMap τ ell prime index q := by
  have projected : indexedTorusProjection τ ell prime index k = 0 := by
    rw [← AddMonoidHom.mem_ker, indexedTorusProjection_ker_analytic]
    exact hk
  simp only [indexedEllipticPointMap, indexedCurvePointMap,
    map_add, projected, add_zero]

theorem indexedEllipticPointMap_eq_of_sub_mem (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q r : SEAComplexLatticeIsogeny.ComplexTorus τ)
    (h : q - r ∈ analyticSubgroup τ ell prime index) :
    indexedEllipticPointMap τ ell prime index q =
      indexedEllipticPointMap τ ell prime index r := by
  have decomposition : q = r + (q - r) := by abel
  rw [decomposition]
  exact indexedEllipticPointMap_add_kernel τ ell prime index r (q - r) h

end Cryptopals.SEAComplexAllDiscriminant
