import SEAComplexFrickePointEquiv
import Mathlib.Tactic

set_option autoImplicit false

/-! Explicit Fricke scaling of the affine elliptic addition formulas.
The secant and tangent slope branches are proved separately so the full
point-group homomorphism can use Mathlib's exact vertical-case split. -/
namespace Cryptopals.SEAComplexFrickeAddition

open SEAComplexFrickePeriod
open SEAComplexFrickeCurveScale
open SEAComplexFrickePointEquiv
open SEAComplexWeierstrassCurve
open SEAComplexJInvariant
open SEAComplexAllQuotientPeriods
open SEAComplexEtaQuotientCoordinates

theorem fricke_x_eq_iff (τ : UpperHalfPlane) (x₁ x₂ : ℂ) :
    (τ : ℂ) ^ 2 * x₁ = (τ : ℂ) ^ 2 * x₂ ↔ x₁ = x₂ := by
  constructor
  · exact mul_left_cancel₀ (pow_ne_zero 2 τ.ne_zero)
  · intro h
    rw [h]

theorem fricke_vertical_iff (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ y₂ : ℂ) :
    ((τ : ℂ) ^ 2 * x₁ = (τ : ℂ) ^ 2 * x₂ ∧
      -(τ : ℂ) ^ 3 * y₁ =
        WeierstrassCurve.Affine.negY (sourceCurve (frickeParameter τ ell))
          ((τ : ℂ) ^ 2 * x₂) (-(τ : ℂ) ^ 3 * y₂)) ↔
      (x₁ = x₂ ∧ y₁ = WeierstrassCurve.Affine.negY
        (quotientCurve τ ell none) x₂ y₂) := by
  have sy : (-(τ : ℂ) ^ 3 * y₁ = (τ : ℂ) ^ 3 * y₂) ↔ y₁ = -y₂ := by
    constructor
    · intro h
      apply mul_left_cancel₀ (pow_ne_zero 3 τ.ne_zero)
      calc
        (τ : ℂ) ^ 3 * y₁ = -((τ : ℂ) ^ 3 * y₂) := by linear_combination -h
        _ = (τ : ℂ) ^ 3 * (-y₂) := by ring
    · intro h
      rw [h]
      ring
  simpa [WeierstrassCurve.Affine.negY, sourceCurve, quotientCurve]
    using and_congr (fricke_x_eq_iff τ x₁ x₂) sy

theorem fricke_slope_secant (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ y₂ : ℂ) (hx : x₁ ≠ x₂) :
    WeierstrassCurve.Affine.slope (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (-(τ : ℂ) ^ 3 * y₁) (-(τ : ℂ) ^ 3 * y₂) =
        -(τ : ℂ) * WeierstrassCurve.Affine.slope
          (quotientCurve τ ell none) x₁ x₂ y₁ y₂ := by
  have hxs : (τ : ℂ) ^ 2 * x₁ ≠ (τ : ℂ) ^ 2 * x₂ :=
    (fricke_x_eq_iff τ x₁ x₂).not.mpr hx
  rw [WeierstrassCurve.Affine.slope_of_X_ne hxs,
    WeierstrassCurve.Affine.slope_of_X_ne hx]
  field_simp [τ.ne_zero, sub_ne_zero.mpr hx, sub_ne_zero.mpr hxs]
  ring

theorem fricke_slope_tangent (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x y : ℂ)
    (hy : y ≠ WeierstrassCurve.Affine.negY
      (quotientCurve τ ell none) x y) :
    WeierstrassCurve.Affine.slope (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x) ((τ : ℂ) ^ 2 * x)
      (-(τ : ℂ) ^ 3 * y) (-(τ : ℂ) ^ 3 * y) =
        -(τ : ℂ) * WeierstrassCurve.Affine.slope
          (quotientCurve τ ell none) x x y y := by
  have hys : -(τ : ℂ) ^ 3 * y ≠
      WeierstrassCurve.Affine.negY
        (sourceCurve (frickeParameter τ ell))
        ((τ : ℂ) ^ 2 * x) (-(τ : ℂ) ^ 3 * y) := by
    intro h
    exact hy ((fricke_vertical_iff τ ell x x y y).mp ⟨rfl, h⟩).2
  rw [WeierstrassCurve.Affine.slope_of_Y_ne rfl hys,
    WeierstrassCurve.Affine.slope_of_Y_ne rfl hy]
  have hden : y - (-y) ≠ 0 := by
    simpa [WeierstrassCurve.Affine.negY, quotientCurve] using
      (sub_ne_zero.mpr hy)
  simp only [sourceCurve, quotientCurve,
    WeierstrassCurve.Affine.negY, zero_mul]
  rw [exceptional_fricke_g₂]
  field_simp [τ.ne_zero, hden]
  have hs : (τ : ℂ) ^ 4 * (τ : ℂ)⁻¹ ^ 3 = (τ : ℂ) := by
    field_simp [τ.ne_zero]
  calc
    _ = ((τ : ℂ) ^ 4 * (τ : ℂ)⁻¹ ^ 3) *
          (-(x ^ 2 * y⁻¹ * 6) +
            (quotientPeriodPair τ ell none).g₂ * y⁻¹ * (1 / 2)) := by ring
    _ = (τ : ℂ) *
          (-(x ^ 2 * y⁻¹ * 6) +
            (quotientPeriodPair τ ell none).g₂ * y⁻¹ * (1 / 2)) := by rw [hs]
    _ = _ := by ring

/-- For two actual curve points outside the vertical branch, the secant
and tangent cases combine into one slope-scaling law. -/
theorem fricke_slope_of_nonvertical (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ y₂ : ℂ)
    (h₁ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₁ y₁)
    (h₂ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₂ y₂)
    (nonvertical : ¬(x₁ = x₂ ∧ y₁ =
      WeierstrassCurve.Affine.negY (quotientCurve τ ell none) x₂ y₂)) :
    WeierstrassCurve.Affine.slope (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (-(τ : ℂ) ^ 3 * y₁) (-(τ : ℂ) ^ 3 * y₂) =
        -(τ : ℂ) * WeierstrassCurve.Affine.slope
          (quotientCurve τ ell none) x₁ x₂ y₁ y₂ := by
  by_cases hx : x₁ = x₂
  · have hy : y₁ ≠ WeierstrassCurve.Affine.negY
        (quotientCurve τ ell none) x₂ y₂ :=
      fun eq => nonvertical ⟨hx, eq⟩
    have heq : y₁ = y₂ :=
      WeierstrassCurve.Affine.Y_eq_of_Y_ne h₁ h₂ hx hy
    subst x₂
    subst y₂
    exact fricke_slope_tangent τ ell x₁ y₁ hy
  · exact fricke_slope_secant τ ell x₁ x₂ y₁ y₂ hx

theorem fricke_addX_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ slope : ℂ) :
    WeierstrassCurve.Affine.addX (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (-(τ : ℂ) * slope) =
        (τ : ℂ) ^ 2 * WeierstrassCurve.Affine.addX
          (quotientCurve τ ell none) x₁ x₂ slope := by
  simp [WeierstrassCurve.Affine.addX, sourceCurve, quotientCurve]
  ring

theorem fricke_addY_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ slope : ℂ) :
    WeierstrassCurve.Affine.addY (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (-(τ : ℂ) ^ 3 * y₁) (-(τ : ℂ) * slope) =
        -(τ : ℂ) ^ 3 *
          WeierstrassCurve.Affine.addY
            (quotientCurve τ ell none) x₁ x₂ y₁ slope := by
  simp [WeierstrassCurve.Affine.addY,
    WeierstrassCurve.Affine.negAddY,
    WeierstrassCurve.Affine.addX,
    WeierstrassCurve.Affine.negY, sourceCurve, quotientCurve]
  ring

theorem fricke_addX_nonvertical (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ y₂ : ℂ)
    (h₁ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₁ y₁)
    (h₂ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₂ y₂)
    (h : ¬(x₁ = x₂ ∧ y₁ = WeierstrassCurve.Affine.negY
      (quotientCurve τ ell none) x₂ y₂)) :
    WeierstrassCurve.Affine.addX
      (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (WeierstrassCurve.Affine.slope
        (sourceCurve (frickeParameter τ ell))
        ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
        (-(τ : ℂ) ^ 3 * y₁) (-(τ : ℂ) ^ 3 * y₂)) =
      (τ : ℂ) ^ 2 * WeierstrassCurve.Affine.addX
        (quotientCurve τ ell none) x₁ x₂
        (WeierstrassCurve.Affine.slope
          (quotientCurve τ ell none) x₁ x₂ y₁ y₂) := by
  rw [fricke_slope_of_nonvertical τ ell x₁ x₂ y₁ y₂ h₁ h₂ h]
  exact fricke_addX_scale τ ell x₁ x₂ _

theorem fricke_addY_nonvertical (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (x₁ x₂ y₁ y₂ : ℂ)
    (h₁ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₁ y₁)
    (h₂ : WeierstrassCurve.Affine.Equation
      (quotientCurve τ ell none) x₂ y₂)
    (h : ¬(x₁ = x₂ ∧ y₁ = WeierstrassCurve.Affine.negY
      (quotientCurve τ ell none) x₂ y₂)) :
    WeierstrassCurve.Affine.addY
      (sourceCurve (frickeParameter τ ell))
      ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
      (-(τ : ℂ) ^ 3 * y₁)
      (WeierstrassCurve.Affine.slope
        (sourceCurve (frickeParameter τ ell))
        ((τ : ℂ) ^ 2 * x₁) ((τ : ℂ) ^ 2 * x₂)
        (-(τ : ℂ) ^ 3 * y₁) (-(τ : ℂ) ^ 3 * y₂)) =
      -(τ : ℂ) ^ 3 * WeierstrassCurve.Affine.addY
        (quotientCurve τ ell none) x₁ x₂ y₁
        (WeierstrassCurve.Affine.slope
          (quotientCurve τ ell none) x₁ x₂ y₁ y₂) := by
  rw [fricke_slope_of_nonvertical τ ell x₁ x₂ y₁ y₂ h₁ h₂ h]
  exact fricke_addY_scale τ ell x₁ x₂ y₁ _

theorem frickeForward_add (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (p q : WeierstrassCurve.Affine.Point (quotientCurve τ ell none)) :
    frickeForward τ ell (p + q) =
      frickeForward τ ell p + frickeForward τ ell q := by
  cases p with
  | zero => rfl
  | some x₁ y₁ h₁ =>
      cases q with
      | zero => rfl
      | some x₂ y₂ h₂ =>
          by_cases hv : x₁ = x₂ ∧ y₁ =
              WeierstrassCurve.Affine.negY
                (quotientCurve τ ell none) x₂ y₂
          · have hvs := (fricke_vertical_iff τ ell x₁ x₂ y₁ y₂).mpr hv
            rw [WeierstrassCurve.Affine.Point.add_of_Y_eq hv.1 hv.2]
            simp only [frickeForward, WeierstrassCurve.Affine.Point.mk]
            exact (WeierstrassCurve.Affine.Point.add_of_Y_eq
              hvs.1 hvs.2).symm
          · have hvs : ¬((τ : ℂ) ^ 2 * x₁ = (τ : ℂ) ^ 2 * x₂ ∧
                -(τ : ℂ) ^ 3 * y₁ =
                  WeierstrassCurve.Affine.negY
                    (sourceCurve (frickeParameter τ ell))
                    ((τ : ℂ) ^ 2 * x₂) (-(τ : ℂ) ^ 3 * y₂)) :=
              fun h => hv ((fricke_vertical_iff τ ell x₁ x₂ y₁ y₂).mp h)
            rw [WeierstrassCurve.Affine.Point.add_some hv]
            simp only [frickeForward, WeierstrassCurve.Affine.Point.mk]
            rw [WeierstrassCurve.Affine.Point.add_some hvs]
            simp only [WeierstrassCurve.Affine.Point.some.injEq]
            exact ⟨(fricke_addX_nonvertical τ ell x₁ x₂ y₁ y₂ h₁.1 h₂.1 hv).symm,
              (fricke_addY_nonvertical τ ell x₁ x₂ y₁ y₂ h₁.1 h₂.1 hv).symm⟩

/-- The exceptional quotient curve and its Fricke-normalized model are
isomorphic as elliptic point groups, by the explicit coordinate scaling. -/
noncomputable def frickePointAddEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    WeierstrassCurve.Affine.Point (quotientCurve τ ell none) ≃+
      WeierstrassCurve.Affine.Point
        (sourceCurve (frickeParameter τ ell)) :=
  { frickePointEquiv τ ell with
    map_add' := frickeForward_add τ ell }

/-- Every ordinary or exceptional quotient now has a specified additive
equivalence to the standard curve at its eta parameter. -/
noncomputable def indexedPointAddEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)] :
    (index : Option (Fin ell)) →
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) ≃+
        WeierstrassCurve.Affine.Point
          (sourceCurve (quotientAnalyticParameter τ ell index))
  | none => frickePointAddEquiv τ ell
  | some _ => AddEquiv.refl _

end Cryptopals.SEAComplexFrickeAddition
