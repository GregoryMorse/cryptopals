import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.GroupTheory.OrderOfElement
import Solution8_59

/-! Connect the executable curve-order certificate's uniqueness argument to
    Mathlib's genuine elliptic-curve point group and Lagrange's theorem. -/
namespace Cryptopals.CurveOrderBridge

open Cryptopals.InvalidCurve

instance finite_curve_points
    {F : Type*} [Field F] [Finite F] (W : WeierstrassCurve.Affine F) :
    Finite W.Point := by
  classical
  have : Finite (F × F) := inferInstance
  have : Finite {xy : F × F // W.Nonsingular xy.fst xy.snd} := inferInstance
  have : Finite (WithZero {xy : F × F // W.Nonsingular xy.fst xy.snd}) := by
    change Finite (Option {xy : F × F // W.Nonsingular xy.fst xy.snd})
    infer_instance
  exact Finite.of_equiv _ W.nonsingularPointEquiv.symm

theorem finite_curve_order_forced
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (lower upper proposed : Nat)
    (hwidth : upper - lower < addOrderOf point)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ Nat.card W.Point)
    (hactualHi : Nat.card W.Point ≤ upper)
    (hproposedPeriod : addOrderOf point ∣ proposed) :
    Nat.card W.Point = proposed := by
  exact (order_unique_from_large_point lower upper (addOrderOf point)
    proposed (Nat.card W.Point) hwidth hproposedLo hproposedHi
    hactualLo hactualHi hproposedPeriod (addOrderOf_dvd_natCard point)).symm

/-- A full point-order witness, Hasse interval, and Lagrange determine the
    curve order without treating point-order divisibility as a premise. -/
theorem finite_curve_order_from_exact_point
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (lower upper proposed : Nat)
    (hpositive : 0 < proposed)
    (hwidth : upper - lower < proposed)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ Nat.card W.Point)
    (hactualHi : Nat.card W.Point ≤ upper)
    (hperiod : proposed • point = 0)
    (hprimitive : ∀ q : Nat, q.Prime → q ∣ proposed →
      (proposed / q) • point ≠ 0) :
    Nat.card W.Point = proposed := by
  have horder : addOrderOf point = proposed :=
    addOrderOf_eq_of_nsmul_and_div_prime_nsmul hpositive hperiod hprimitive
  exact finite_curve_order_forced point lower upper proposed
    (horder ▸ hwidth) hproposedLo hproposedHi hactualLo hactualHi
    (horder ▸ dvd_refl proposed)

/-- A single non-annihilation check at a prime factor of an annihilating
    scalar forces that prime into the point order. -/
theorem prime_component_divides_point_order
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (proposed q : Nat)
    (hq : q.Prime) (hqproposed : q ∣ proposed)
    (hperiod : proposed • point = 0)
    (hnonzero : (proposed / q) • point ≠ 0) :
    q ∣ addOrderOf point := by
  by_contra hnot
  have hcoprime : (addOrderOf point).Coprime q :=
    (hq.coprime_iff_not_dvd.mpr hnot).symm
  have hdiv : addOrderOf point ∣ proposed :=
    addOrderOf_dvd_iff_nsmul_eq_zero.mpr hperiod
  have hfactor : proposed = q * (proposed / q) := by
    simpa [Nat.mul_comm] using (Nat.mul_div_cancel' hqproposed).symm
  have hquotient : addOrderOf point ∣ proposed / q :=
    hcoprime.dvd_of_dvd_mul_left (hfactor ▸ hdiv)
  exact hnonzero (addOrderOf_dvd_iff_nsmul_eq_zero.mp hquotient)

/-- One prime component wider than the Hasse interval suffices to certify
    the complete curve order. -/
theorem finite_curve_order_from_large_prime
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (lower upper proposed q : Nat)
    (hq : q.Prime) (hqproposed : q ∣ proposed)
    (hwidth : upper - lower < q)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ Nat.card W.Point)
    (hactualHi : Nat.card W.Point ≤ upper)
    (hperiod : proposed • point = 0)
    (hnonzero : (proposed / q) • point ≠ 0) :
    Nat.card W.Point = proposed := by
  have hqOrder : q ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q hq hqproposed
      hperiod hnonzero
  have hpositive : 0 < addOrderOf point := addOrderOf_pos point
  have hlarge : q ≤ addOrderOf point := Nat.le_of_dvd hpositive hqOrder
  exact finite_curve_order_forced point lower upper proposed
    (lt_of_lt_of_le hwidth hlarge) hproposedLo hproposedHi hactualLo hactualHi
    (addOrderOf_dvd_iff_nsmul_eq_zero.mpr hperiod)

/-- Two coprime prime components can jointly span the Hasse interval. -/
theorem finite_curve_order_from_two_components
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (lower upper proposed q₁ q₂ : Nat)
    (hq₁ : q₁.Prime) (hq₂ : q₂.Prime)
    (hdiv₁ : q₁ ∣ proposed) (hdiv₂ : q₂ ∣ proposed)
    (hcoprime : q₁.Coprime q₂)
    (hwidth : upper - lower < q₁ * q₂)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ Nat.card W.Point)
    (hactualHi : Nat.card W.Point ≤ upper)
    (hperiod : proposed • point = 0)
    (hnonzero₁ : (proposed / q₁) • point ≠ 0)
    (hnonzero₂ : (proposed / q₂) • point ≠ 0) :
    Nat.card W.Point = proposed := by
  have h₁ : q₁ ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q₁ hq₁ hdiv₁
      hperiod hnonzero₁
  have h₂ : q₂ ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q₂ hq₂ hdiv₂
      hperiod hnonzero₂
  have hproduct : q₁ * q₂ ∣ addOrderOf point :=
    hcoprime.mul_dvd_of_dvd_of_dvd h₁ h₂
  have hpositive : 0 < addOrderOf point := addOrderOf_pos point
  have hlarge : q₁ * q₂ ≤ addOrderOf point :=
    Nat.le_of_dvd hpositive hproduct
  exact finite_curve_order_forced point lower upper proposed
    (lt_of_lt_of_le hwidth hlarge) hproposedLo hproposedHi hactualLo hactualHi
    (addOrderOf_dvd_iff_nsmul_eq_zero.mpr hperiod)

/-- Three prime components cover the published b=210 point-order witness. -/
theorem finite_curve_order_from_three_components
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point) (lower upper proposed q₁ q₂ q₃ : Nat)
    (hq₁ : q₁.Prime) (hq₂ : q₂.Prime) (hq₃ : q₃.Prime)
    (hdiv₁ : q₁ ∣ proposed) (hdiv₂ : q₂ ∣ proposed)
    (hdiv₃ : q₃ ∣ proposed)
    (hcoprime₁₂ : q₁.Coprime q₂)
    (hcoprime₁₂₃ : (q₁ * q₂).Coprime q₃)
    (hwidth : upper - lower < q₁ * q₂ * q₃)
    (hproposedLo : lower ≤ proposed) (hproposedHi : proposed ≤ upper)
    (hactualLo : lower ≤ Nat.card W.Point)
    (hactualHi : Nat.card W.Point ≤ upper)
    (hperiod : proposed • point = 0)
    (hnonzero₁ : (proposed / q₁) • point ≠ 0)
    (hnonzero₂ : (proposed / q₂) • point ≠ 0)
    (hnonzero₃ : (proposed / q₃) • point ≠ 0) :
    Nat.card W.Point = proposed := by
  have h₁ : q₁ ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q₁ hq₁ hdiv₁
      hperiod hnonzero₁
  have h₂ : q₂ ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q₂ hq₂ hdiv₂
      hperiod hnonzero₂
  have h₃ : q₃ ∣ addOrderOf point :=
    prime_component_divides_point_order point proposed q₃ hq₃ hdiv₃
      hperiod hnonzero₃
  have hproduct : q₁ * q₂ * q₃ ∣ addOrderOf point :=
    hcoprime₁₂₃.mul_dvd_of_dvd_of_dvd
      (hcoprime₁₂.mul_dvd_of_dvd_of_dvd h₁ h₂) h₃
  have hpositive : 0 < addOrderOf point := addOrderOf_pos point
  have hlarge : q₁ * q₂ * q₃ ≤ addOrderOf point :=
    Nat.le_of_dvd hpositive hproduct
  exact finite_curve_order_forced point lower upper proposed
    (lt_of_lt_of_le hwidth hlarge) hproposedLo hproposedHi hactualLo hactualHi
    (addOrderOf_dvd_iff_nsmul_eq_zero.mpr hperiod)

end Cryptopals.CurveOrderBridge
