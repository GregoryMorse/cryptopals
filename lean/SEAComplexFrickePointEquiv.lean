import SEAComplexFrickeCurveScale
import SEAComplexAllDiscriminant
import Mathlib.Tactic

set_option autoImplicit false

/-! The explicit Fricke curve scaling induces an explicit coordinate
bijection on complex Weierstrass points. This is an algebraic point-model
bridge; preservation of the elliptic group law remains separate. -/
namespace Cryptopals.SEAComplexFrickePointEquiv

open SEAComplexFrickePeriod
open SEAComplexFrickeCurveScale
open SEAComplexWeierstrassCurve
open SEAComplexJInvariant
open SEAComplexAllDiscriminant
open SEAComplexEtaQuotientCoordinates

theorem fricke_equation_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x y : ℂ) :
    WeierstrassCurve.Affine.Equation (sourceCurve (frickeParameter τ ell))
        ((τ : ℂ) ^ 2 * x) (-(τ : ℂ) ^ 3 * y) ↔
      WeierstrassCurve.Affine.Equation (quotientCurve τ ell none) x y := by
  rw [WeierstrassCurve.Affine.equation_iff,
    WeierstrassCurve.Affine.equation_iff]
  simp only [sourceCurve, quotientCurve, zero_mul, add_zero]
  rw [exceptional_fricke_g₂, exceptional_fricke_g₃]
  constructor <;> intro h
  · have nonzero : (τ : ℂ) ^ 6 ≠ 0 := pow_ne_zero _ τ.ne_zero
    apply (mul_left_cancel₀ nonzero)
    linear_combination h
  · linear_combination (τ : ℂ) ^ 6 * h

theorem fricke_inverse_equation_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x y : ℂ) :
    WeierstrassCurve.Affine.Equation (quotientCurve τ ell none)
        (x / (τ : ℂ) ^ 2) (-y / (τ : ℂ) ^ 3) ↔
      WeierstrassCurve.Affine.Equation
        (sourceCurve (frickeParameter τ ell)) x y := by
  have hx : (τ : ℂ) ^ 2 * (x / (τ : ℂ) ^ 2) = x := by
    field_simp [τ.ne_zero]
  have hy : -(τ : ℂ) ^ 3 * (-y / (τ : ℂ) ^ 3) = y := by
    field_simp [τ.ne_zero]
  have h := fricke_equation_iff τ ell
    (x / (τ : ℂ) ^ 2) (-y / (τ : ℂ) ^ 3)
  rw [hx, hy] at h
  exact h.symm

noncomputable def frickeForward (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    WeierstrassCurve.Affine.Point (quotientCurve τ ell none) →
      WeierstrassCurve.Affine.Point
        (sourceCurve (frickeParameter τ ell))
  | .zero => .zero
  | .some x y h =>
      .mk ((fricke_equation_iff τ ell x y).2 h.1)

noncomputable def frickeBackward (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    WeierstrassCurve.Affine.Point
        (sourceCurve (frickeParameter τ ell)) →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell none)
  | .zero => .zero
  | .some x y h => by
      letI := quotientCurve_isElliptic τ ell none
      exact .mk ((fricke_inverse_equation_iff τ ell x y).2 h.1)

noncomputable def frickePointEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    WeierstrassCurve.Affine.Point (quotientCurve τ ell none) ≃
      WeierstrassCurve.Affine.Point
        (sourceCurve (frickeParameter τ ell)) where
  toFun := frickeForward τ ell
  invFun := frickeBackward τ ell
  left_inv := by
    intro p
    cases p with
    | zero => rfl
    | some x y h =>
        simp [frickeForward, frickeBackward,
          WeierstrassCurve.Affine.Point.mk]
        field_simp [τ.ne_zero]
        exact ⟨trivial, trivial⟩
  right_inv := by
    intro p
    cases p with
    | zero => rfl
    | some x y h =>
        simp [frickeForward, frickeBackward,
          WeierstrassCurve.Affine.Point.mk]
        field_simp [τ.ne_zero]
        exact ⟨trivial, trivial⟩

theorem frickeForward_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (p : WeierstrassCurve.Affine.Point (quotientCurve τ ell none)) :
    frickeForward τ ell (-p) = -frickeForward τ ell p := by
  cases p with
  | zero => rfl
  | some x y h =>
      rw [WeierstrassCurve.Affine.Point.neg_some (h := h)]
      simp only [frickeForward, WeierstrassCurve.Affine.Point.mk]
      rw [WeierstrassCurve.Affine.Point.neg_some]
      simp [sourceCurve, quotientCurve, WeierstrassCurve.Affine.negY]

/-- The same point-model interface for every prime-index target. Ordinary
models need no coordinate change; the exceptional model uses the explicit
Fricke scaling. -/
noncomputable def indexedPointEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    (index : Option (Fin ell)) →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) ≃
        WeierstrassCurve.Affine.Point
          (sourceCurve (quotientAnalyticParameter τ ell index))
  | none => frickePointEquiv τ ell
  | some _ => Equiv.refl _

theorem indexedPointEquiv_neg (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (index : Option (Fin ell))
    (p : WeierstrassCurve.Affine.Point (quotientCurve τ ell index)) :
    indexedPointEquiv τ ell index (-p) =
      -indexedPointEquiv τ ell index p := by
  cases index with
  | none => exact frickeForward_neg τ ell p
  | some r => rfl

end Cryptopals.SEAComplexFrickePointEquiv
