import MathlibCurveOrder
import PrattOrder
import Mathlib.Analysis.Real.Sqrt
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum

/-! Concrete point-order consequences for the four published challenge 59
    orders. The remaining hypotheses are the Hasse interval and Mathlib-group
    interpretations of the separately checked Jacobian witness calculations. -/
namespace Cryptopals.PublishedCurveOrders

open Cryptopals.CurveOrderBridge

private def lower : Nat := 233970423115425145493727851311137087403
private def upper : Nat := 233970423115425145554912218349186948465

/-! The elementary Stepanov bound for a cubic, |N_affine - p| < 15√p,
    gives a wider interval than Hasse.  It is nevertheless narrow enough for
    every selected point-order component below.  The two endpoints use
    15 * (⌊√p⌋ + 1), so converting the strict real bound needs no rounding
    assumption.  The bound itself is not imported or asserted here. -/
private def weakLower : Nat := 233970423115425145294878658437475038944
private def weakUpper : Nat := 233970423115425145753761411222848996924

/-- Exact integer rounding of the cubic Stepanov estimate for this field.
    This theorem converts an analytic premise; it does not prove that premise. -/
theorem weak_interval_of_stepanov_bound (count : Nat)
    (hbound : |(233970423115425145524320034830162017934 : ℝ) - count| <
      15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    weakLower ≤ count ∧ count ≤ weakUpper := by
  have hsqrt :
      Real.sqrt (233970423115425145524320034830162017933 : ℝ) ≤
        (15296091759512465266 : ℝ) := by
    apply (Real.sqrt_le_iff).2
    constructor
    · norm_num
    · norm_num
  obtain ⟨hlo, hhi⟩ := abs_lt.mp hbound
  constructor
  · have hreal : (weakLower : ℝ) ≤ count := by
      dsimp [weakLower]
      nlinarith
    exact_mod_cast hreal
  · have hreal : (count : ℝ) ≤ weakUpper := by
      dsimp [weakUpper]
      nlinarith
    exact_mod_cast hreal

theorem base_order_from_point
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : lower ≤ Nat.card W.Point) (hhi : Nat.card W.Point ≤ upper)
    (hperiod : 233970423115425145498902418297807005944 • point = 0)
    (hnonzero : (233970423115425145498902418297807005944 /
      29246302889428143187362802287225875743) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145498902418297807005944 := by
  exact finite_curve_order_from_large_prime point lower upper
    233970423115425145498902418297807005944
    29246302889428143187362802287225875743
    PrattOrder.prime_29246302889428143187362802287225875743
    (by decide) (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero

theorem b210_order_from_point
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : lower ≤ Nat.card W.Point) (hhi : Nat.card W.Point ≤ upper)
    (hperiod : 233970423115425145550826547352470124412 • point = 0)
    (hnonzero₁ : (233970423115425145550826547352470124412 /
      39726369581) • point ≠ 0)
    (hnonzero₂ : (233970423115425145550826547352470124412 /
      109138087) • point ≠ 0)
    (hnonzero₃ : (233970423115425145550826547352470124412 /
      45361) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145550826547352470124412 := by
  exact finite_curve_order_from_three_components point lower upper
    233970423115425145550826547352470124412
    39726369581 109138087 45361
    PrattOrder.prime_39726369581 PrattOrder.prime_109138087
    PrattOrder.prime_45361
    (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero₁ hnonzero₂ hnonzero₃

theorem b504_order_from_point
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : lower ≤ Nat.card W.Point) (hhi : Nat.card W.Point ≤ upper)
    (hperiod : 233970423115425145544350131142039591210 • point = 0)
    (hnonzero : (233970423115425145544350131142039591210 /
      11810604523200031240395593) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145544350131142039591210 := by
  exact finite_curve_order_from_large_prime point lower upper
    233970423115425145544350131142039591210
    11810604523200031240395593
    PrattOrder.prime_11810604523200031240395593
    (by decide) (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero

theorem b727_order_from_point
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : lower ≤ Nat.card W.Point) (hhi : Nat.card W.Point ≤ upper)
    (hperiod : 233970423115425145545378039958152057148 • point = 0)
    (hnonzero₁ : (233970423115425145545378039958152057148 /
      663413139201923717) • point ≠ 0)
    (hnonzero₂ : (233970423115425145545378039958152057148 /
      13799) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145545378039958152057148 := by
  exact finite_curve_order_from_two_components point lower upper
    233970423115425145545378039958152057148
    663413139201923717 13799
    PrattOrder.prime_663413139201923717 PrattOrder.prime_13799
    (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) hlo hhi hperiod hnonzero₁ hnonzero₂

theorem base_order_from_weak_interval
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : weakLower ≤ Nat.card W.Point)
    (hhi : Nat.card W.Point ≤ weakUpper)
    (hperiod : 233970423115425145498902418297807005944 • point = 0)
    (hnonzero : (233970423115425145498902418297807005944 /
      29246302889428143187362802287225875743) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145498902418297807005944 := by
  exact finite_curve_order_from_large_prime point weakLower weakUpper
    233970423115425145498902418297807005944
    29246302889428143187362802287225875743
    PrattOrder.prime_29246302889428143187362802287225875743
    (by decide) (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero

theorem b210_order_from_weak_interval
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : weakLower ≤ Nat.card W.Point)
    (hhi : Nat.card W.Point ≤ weakUpper)
    (hperiod : 233970423115425145550826547352470124412 • point = 0)
    (hnonzero₁ : (233970423115425145550826547352470124412 /
      39726369581) • point ≠ 0)
    (hnonzero₂ : (233970423115425145550826547352470124412 /
      109138087) • point ≠ 0)
    (hnonzero₃ : (233970423115425145550826547352470124412 /
      45361) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145550826547352470124412 := by
  exact finite_curve_order_from_three_components point weakLower weakUpper
    233970423115425145550826547352470124412
    39726369581 109138087 45361
    PrattOrder.prime_39726369581 PrattOrder.prime_109138087
    PrattOrder.prime_45361
    (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero₁ hnonzero₂ hnonzero₃

theorem b504_order_from_weak_interval
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : weakLower ≤ Nat.card W.Point)
    (hhi : Nat.card W.Point ≤ weakUpper)
    (hperiod : 233970423115425145544350131142039591210 • point = 0)
    (hnonzero : (233970423115425145544350131142039591210 /
      11810604523200031240395593) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145544350131142039591210 := by
  exact finite_curve_order_from_large_prime point weakLower weakUpper
    233970423115425145544350131142039591210
    11810604523200031240395593
    PrattOrder.prime_11810604523200031240395593
    (by decide) (by decide) (by decide) (by decide) hlo hhi
    hperiod hnonzero

theorem b727_order_from_weak_interval
    {F : Type*} [Field F] [Finite F] [DecidableEq F]
    {W : WeierstrassCurve.Affine F} [W.IsElliptic]
    (point : W.Point)
    (hlo : weakLower ≤ Nat.card W.Point)
    (hhi : Nat.card W.Point ≤ weakUpper)
    (hperiod : 233970423115425145545378039958152057148 • point = 0)
    (hnonzero₁ : (233970423115425145545378039958152057148 /
      663413139201923717) • point ≠ 0)
    (hnonzero₂ : (233970423115425145545378039958152057148 /
      13799) • point ≠ 0) :
    Nat.card W.Point = 233970423115425145545378039958152057148 := by
  exact finite_curve_order_from_two_components point weakLower weakUpper
    233970423115425145545378039958152057148
    663413139201923717 13799
    PrattOrder.prime_663413139201923717 PrattOrder.prime_13799
    (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide) hlo hhi hperiod hnonzero₁ hnonzero₂

end Cryptopals.PublishedCurveOrders
