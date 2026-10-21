import ConcreteCurve210Checks
import PublishedCurveOrders
import ConcreteCurvePointCount

namespace Cryptopals.ConcreteCurve

theorem b210_order_of_concrete_checks
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 210).Point)
    (hhi : Nat.card (curve 210).Point ≤
      233970423115425145554912218349186948465)
    (hperiod : 233970423115425145550826547352470124412 • point210 = 0)
    (hnonzero₁ : (233970423115425145550826547352470124412 /
      39726369581) • point210 ≠ 0)
    (hnonzero₂ : (233970423115425145550826547352470124412 /
      109138087) • point210 ≠ 0)
    (hnonzero₃ : (233970423115425145550826547352470124412 /
      45361) • point210 ≠ 0) :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 := by
  exact PublishedCurveOrders.b210_order_from_point point210 hlo hhi
    hperiod hnonzero₁ hnonzero₂ hnonzero₃

theorem b210_order_from_hasse
    (hlo : 233970423115425145493727851311137087403 ≤
      Nat.card (curve 210).Point)
    (hhi : Nat.card (curve 210).Point ≤
      233970423115425145554912218349186948465) :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 :=
  b210_order_of_concrete_checks hlo hhi b210_period
    b210_first_component_nonzero b210_second_component_nonzero
    b210_third_component_nonzero

theorem b210_order_from_weak_interval
    (hlo : 233970423115425145294878658437475038944 ≤
      Nat.card (curve 210).Point)
    (hhi : Nat.card (curve 210).Point ≤
      233970423115425145753761411222848996924) :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 :=
  PublishedCurveOrders.b210_order_from_weak_interval point210 hlo hhi
    b210_period b210_first_component_nonzero
    b210_second_component_nonzero b210_third_component_nonzero

theorem b210_order_from_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017934 : ℝ) -
        (Nat.card (curve 210).Point : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 := by
  obtain ⟨hlo, hhi⟩ :=
    PublishedCurveOrders.weak_interval_of_stepanov_bound _ hbound
  exact b210_order_from_weak_interval hlo hhi

theorem b210_order_from_affine_stepanov_bound
    (hbound :
      |(233970423115425145524320034830162017933 : ℝ) -
        (Nat.card {xy : F × F // xy.2 ^ 2 =
          (ConcreteCurvePointCount.shortPolynomial 210).eval xy.1} : ℝ)| <
        15 * Real.sqrt (233970423115425145524320034830162017933 : ℝ)) :
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 := by
  apply b210_order_from_stepanov_bound
  exact ConcreteCurvePointCount.point_bound_of_affine_bound 210 hbound

end Cryptopals.ConcreteCurve
