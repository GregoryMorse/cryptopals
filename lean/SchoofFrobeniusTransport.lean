import SchoofFrobeniusPoint

/-! Identify finite-field coordinate Frobenius with the short-curve
homomorphism used by the source scan, without changing coordinates. -/
namespace Cryptopals.SchoofFrobeniusTransport

open WeierstrassCurve WeierstrassCurve.Affine
open Cryptopals.QuadraticTwistCount

theorem prime_curve_baseChange (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] :
    (shortCurve (a : ZMod p) (b : ZMod p)).baseChange K =
      shortCurve (a : K) (b : K) := by
  ext <;> simp [shortCurve, WeierstrassCurve.baseChange]

private noncomputable def pointEquivOfEq {K : Type*} [Field K] [DecidableEq K]
    {C D : WeierstrassCurve.Affine K} (same : C = D) : C.Point ≃+ D.Point := by
  cases same
  exact AddEquiv.refl _

private theorem pointEquivOfEq_some {K : Type*} [Field K] [DecidableEq K]
    {C D : WeierstrassCurve.Affine K} (same : C = D) (x y : K)
    (point : C.Nonsingular x y) :
    ∃ target : D.Nonsingular x y,
      pointEquivOfEq same (Point.some x y point) = Point.some x y target := by
  cases same
  exact ⟨point, rfl⟩

noncomputable def shortEquiv (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K] :
    ((shortCurve (a : ZMod p) (b : ZMod p)).baseChange K).Point ≃+
      (shortCurve (a : K) (b : K)).Point :=
  pointEquivOfEq (prime_curve_baseChange p a b)

theorem short_equiv_some (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    (x y : K)
    (point : ((shortCurve (a : ZMod p) (b : ZMod p)).baseChange K).Nonsingular x y) :
    ∃ target : (shortCurve (a : K) (b : K)).Nonsingular x y,
      shortEquiv p a b (Point.some x y point) = Point.some x y target :=
  pointEquivOfEq_some (prime_curve_baseChange p a b) x y point

theorem frobenius_commutes (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K] [CharP K p]
    (point : ((shortCurve (a : ZMod p) (b : ZMod p)).baseChange K).Point) :
    shortEquiv p a b (Point.map (FiniteField.frobeniusAlgHom (ZMod p) K) point) =
      SchoofFrobeniusPoint.shortCurveFrobenius a b p (shortEquiv p a b point) := by
  cases point with
  | zero =>
    change shortEquiv p a b 0 = SchoofFrobeniusPoint.shortCurveFrobenius a b p (shortEquiv p a b 0)
    rw [_root_.map_zero, _root_.map_zero]
  | some x y point =>
    obtain ⟨target, targetEq⟩ := short_equiv_some p a b x y point
    obtain ⟨powered, poweredEq⟩ := SchoofFrobeniusPoint.shortCurveFrobenius_some a b p x y target
    rw [targetEq, poweredEq, Point.map_some]
    obtain ⟨mapped, mappedEq⟩ := short_equiv_some p a b _ _
      (((shortCurve (a : ZMod p) (b : ZMod p)).baseChange_nonsingular
        (FiniteField.frobeniusAlgHom (ZMod p) K).injective x y).mpr point)
    simpa only [FiniteField.coe_frobeniusAlgHom, ZMod.card] using mappedEq

end Cryptopals.SchoofFrobeniusTransport
