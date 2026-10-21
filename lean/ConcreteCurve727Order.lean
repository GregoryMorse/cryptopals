import ConcreteCurve727Checks
import PublishedCurveOrders
import ConcreteCurvePointCount

namespace Cryptopals.ConcreteCurve

theorem b727_order_of_concrete_checks
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 727).Point)
    (hhi : Nat.card (curve 727).Point ≤
      233970423115425145554912218349186948465)
    (hperiod : 233970423115425145545378039958152057148 • point727 = 0)
    (hnonzero₁ : (233970423115425145545378039958152057148 /
      663413139201923717) • point727 ≠ 0)
    (hnonzero₂ : (233970423115425145545378039958152057148 /
      13799) • point727 ≠ 0) :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 := by
  exact PublishedCurveOrders.b727_order_from_point point727 hlo hhi
    hperiod hnonzero₁ hnonzero₂

theorem b727_order_from_hasse
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 727).Point)
    (hhi : Nat.card (curve 727).Point ≤
      233970423115425145554912218349186948465) :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 :=
  b727_order_of_concrete_checks hlo hhi b727_period
    b727_first_component_nonzero b727_second_component_nonzero

theorem b727_order_from_weak_interval
    (hlo : 233970423115425145294878658437475038944 ≤
      Nat.card (curve 727).Point)
    (hhi : Nat.card (curve 727).Point ≤
      233970423115425145753761411222848996924) :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 :=
  PublishedCurveOrders.b727_order_from_weak_interval point727 hlo hhi
    b727_period b727_first_component_nonzero b727_second_component_nonzero

theorem b727_order_from_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017934 : ℝ) -
        (Nat.card (curve 727).Point : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 := by
  obtain ⟨hlo, hhi⟩ :=
    PublishedCurveOrders.weak_interval_of_stepanov_bound _ hbound
  exact b727_order_from_weak_interval hlo hhi

theorem b727_order_from_affine_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017933 : ℝ) -
        (Nat.card {xy : F × F // xy.2 ^ 2 =
          (ConcreteCurvePointCount.shortPolynomial 727).eval xy.1} : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 := by
  apply b727_order_from_stepanov_bound
  exact ConcreteCurvePointCount.point_bound_of_affine_bound 727 hbound

end Cryptopals.ConcreteCurve
