import ConcreteCurve504Checks
import PublishedCurveOrders
import ConcreteCurvePointCount

namespace Cryptopals.ConcreteCurve

theorem b504_order_of_concrete_checks
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 504).Point)
    (hhi : Nat.card (curve 504).Point ≤
      233970423115425145554912218349186948465)
    (hperiod : 233970423115425145544350131142039591210 • point504 = 0)
    (hnonzero : (233970423115425145544350131142039591210 /
      11810604523200031240395593) • point504 ≠ 0) :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 := by
  exact PublishedCurveOrders.b504_order_from_point point504 hlo hhi
    hperiod hnonzero

theorem b504_order_from_hasse
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 504).Point)
    (hhi : Nat.card (curve 504).Point ≤
      233970423115425145554912218349186948465) :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 :=
  b504_order_of_concrete_checks hlo hhi b504_period
    b504_component_nonzero

theorem b504_order_from_weak_interval
    (hlo : 233970423115425145294878658437475038944 ≤
      Nat.card (curve 504).Point)
    (hhi : Nat.card (curve 504).Point ≤
      233970423115425145753761411222848996924) :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 :=
  PublishedCurveOrders.b504_order_from_weak_interval point504 hlo hhi
    b504_period b504_component_nonzero

theorem b504_order_from_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017934 : ℝ) -
        (Nat.card (curve 504).Point : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 := by
  obtain ⟨hlo, hhi⟩ :=
    PublishedCurveOrders.weak_interval_of_stepanov_bound _ hbound
  exact b504_order_from_weak_interval hlo hhi

theorem b504_order_from_affine_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017933 : ℝ) -
        (Nat.card {xy : F × F // xy.2 ^ 2 =
          (ConcreteCurvePointCount.shortPolynomial 504).eval xy.1} : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 := by
  apply b504_order_from_stepanov_bound
  exact ConcreteCurvePointCount.point_bound_of_affine_bound 504 hbound

end Cryptopals.ConcreteCurve
