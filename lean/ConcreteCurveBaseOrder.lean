import ConcreteCurveBaseChecks
import PublishedCurveOrders
import ConcreteCurvePointCount

namespace Cryptopals.ConcreteCurve

theorem base_order_of_concrete_checks
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 11279326).Point)
    (hhi : Nat.card (curve 11279326).Point ≤
      233970423115425145554912218349186948465)
    (hperiod : 233970423115425145498902418297807005944 • basePoint = 0)
    (hnonzero : (233970423115425145498902418297807005944 /
      29246302889428143187362802287225875743) • basePoint ≠ 0) :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  exact PublishedCurveOrders.base_order_from_point basePoint hlo hhi
    hperiod hnonzero

theorem base_order_from_hasse
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 11279326).Point)
    (hhi : Nat.card (curve 11279326).Point ≤
      233970423115425145554912218349186948465) :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  apply base_order_of_concrete_checks hlo hhi base_period
  simpa using base_eight_nonzero

/-- The published order also follows from the weaker cubic Stepanov interval.
    The interval bounds remain explicit hypotheses until a compatible proof
    of that estimate is connected to this Mathlib curve. -/
theorem base_order_from_weak_interval
    (hlo : 233970423115425145294878658437475038944 ≤
      Nat.card (curve 11279326).Point)
    (hhi : Nat.card (curve 11279326).Point ≤
      233970423115425145753761411222848996924) :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  apply PublishedCurveOrders.base_order_from_weak_interval basePoint
    hlo hhi base_period
  simpa using base_eight_nonzero

theorem base_order_from_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017934 : ℝ) -
        (Nat.card (curve 11279326).Point : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  obtain ⟨hlo, hhi⟩ :=
    PublishedCurveOrders.weak_interval_of_stepanov_bound _ hbound
  exact base_order_from_weak_interval hlo hhi

theorem base_order_from_affine_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017933 : ℝ) -
        (Nat.card {xy : F × F // xy.2 ^ 2 =
          (ConcreteCurvePointCount.shortPolynomial 11279326).eval xy.1} : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 := by
  apply base_order_from_stepanov_bound
  exact ConcreteCurvePointCount.point_bound_of_affine_bound 11279326 hbound

end Cryptopals.ConcreteCurve
