import SEAComplexCurveKernel
import Mathlib.Tactic

/-! The raw Weierstrass equation has a point-at-infinity representation
without a nonsingularity premise. This separates the unconditional
`ell`-point fiber calculation from the remaining proof that its cubic is
an elliptic curve. -/
namespace Cryptopals.SEAComplexRawCurveFiber

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexWeierstrassDescent
open SEAComplexWeierstrassCurve
open SEAComplexCurveKernel

abbrev RawCurvePoint (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :=
  Option {xy : ℂ × ℂ //
    WeierstrassCurve.Affine.Equation (quotientCurve τ ell index)
      xy.1 xy.2}

noncomputable def rawCurvePoint (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    RawCurvePoint τ ell index := by
  classical
  by_cases h : q = 0
  · exact none
  · exact some ⟨(quotientP τ ell prime index q,
        quotientPDerivative τ ell prime index q / 2),
        quotientCurve_affine_equation τ ell prime index q h⟩

theorem rawCurvePoint_eq_none_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    rawCurvePoint τ ell prime index q = none ↔ q = 0 := by
  by_cases h : q = 0 <;> simp [rawCurvePoint, h]

noncomputable def indexedRawCurvePointMap (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    ComplexTorus τ → RawCurvePoint τ ell index :=
  fun q => rawCurvePoint τ ell prime index
    (indexedTorusProjection τ ell prime index q)

theorem indexedRawCurvePointMap_eq_none_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ComplexTorus τ) :
    indexedRawCurvePointMap τ ell prime index q = none ↔
      q ∈ indexedTorusKernel τ ell prime index := by
  rw [indexedRawCurvePointMap,
    rawCurvePoint_eq_none_iff τ ell prime index,
    ← AddMonoidHom.mem_ker, indexedTorusProjection_ker]

theorem indexedRawCurveZeroFiber_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Nat.card {q : ComplexTorus τ //
      indexedRawCurvePointMap τ ell prime index q = none} = ell := by
  have equivalence :
      {q : ComplexTorus τ //
        indexedRawCurvePointMap τ ell prime index q = none} ≃
          indexedTorusKernel τ ell prime index :=
    Equiv.subtypeEquivProp
      (funext fun q => propext
        (indexedRawCurvePointMap_eq_none_iff τ ell prime index q))
  exact (Nat.card_congr equivalence).trans
    (indexedTorusKernel_card τ ell prime index)

noncomputable def ellipticPointToRaw (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell)) :
    WeierstrassCurve.Affine.Point (quotientCurve τ ell index) →
      RawCurvePoint τ ell index
  | .zero => none
  | .some x y h => some ⟨(x, y), h.1⟩

theorem rawCurvePoint_agrees_with_elliptic_point (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (nonzero : (quotientPeriodPair τ ell index).g₂ ^ 3 -
      27 * (quotientPeriodPair τ ell index).g₃ ^ 2 ≠ 0)
    (q : ℂ ⧸ (analyticSuperlatticeEquiv τ ell prime index).val) :
    rawCurvePoint τ ell prime index q =
      ellipticPointToRaw τ ell index
        (quotientCurvePoint τ ell prime index nonzero q) := by
  by_cases h : q = 0
  · subst q
    simp [rawCurvePoint, quotientCurvePoint_zero, ellipticPointToRaw]
  · simp [rawCurvePoint, quotientCurvePoint, h, ellipticPointToRaw,
      WeierstrassCurve.Affine.Point.mk]

end Cryptopals.SEAComplexRawCurveFiber
