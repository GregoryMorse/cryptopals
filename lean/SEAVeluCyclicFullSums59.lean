import SEAVeluGenericActualTargetCurve
import Mathlib.GroupTheory.SpecificGroups.Cyclic.Basic

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The genuine odd cyclic Vélu quotient has the classical full-kernel
coefficient sums. This form can be compared directly with an analytic
quotient without choosing an orientation of the half-kernel roots. -/
namespace Cryptopals.SEAVeluCyclicFullSums59

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAVeluGenericActualTargetCurve WeierstrassCurve.Affine

theorem generator_of_prime_card {G : Type*} [AddGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] (H : AddSubgroup G)
    (card : Nat.card H = ell) :
    ∃ P : G, AddSubgroup.zmultiples P = H ∧ addOrderOf P = ell := by
  let _ : IsAddCyclic H := isAddCyclic_of_prime_card card
  obtain ⟨point, generates⟩ := isAddCyclic_iff_exists_zmultiples_eq_top.mp
    (inferInstance : IsAddCyclic H)
  have image := congrArg (AddSubgroup.map H.subtype) generates
  rw [AddMonoidHom.map_zmultiples, AddSubgroup.map_top, AddSubgroup.range_subtype] at image
  refine ⟨point, image, ?_⟩
  rw [← Nat.card_zmultiples]
  erw [image, card]

theorem cyclic_nonzero_sum {G F : Type*} [AddCommGroup G] [DecidableEq G]
    [CommRing F] (point : G) (d : Nat) (order : addOrderOf point = 2 * d + 1)
    [enumeration : Fintype (AddSubgroup.zmultiples point)]
    (value : G → F) (opposite : ∀ P, value (-P) = value P) :
    (∑ Q ∈ (Finset.univ : Finset (AddSubgroup.zmultiples point)).erase 0,
      value (Q : G)) = 2 * ∑ i : Fin d, value (halfPoint point d i) := by
  classical
  have same : enumeration = cyclicFintype point d order := Subsingleton.elim _ _
  cases same
  let _ := cyclicFintype point d order
  let masked : G → F := fun Q => if Q = 0 then 0 else value Q
  have paired := cyclic_subgroup_coordinate_sum point d order masked
    (by simp [masked]) (by intro Q; simp [masked, opposite])
  have left : (∑ Q : AddSubgroup.zmultiples point, masked (Q : G)) =
      ∑ Q ∈ (Finset.univ : Finset (AddSubgroup.zmultiples point)).erase 0,
        value (Q : G) := by
    rw [← Finset.sum_erase_add _ _ (Finset.mem_univ
      (0 : AddSubgroup.zmultiples point))]
    simp only [AddSubgroup.coe_zero, masked, ite_eq_left rfl, add_zero]
    apply Finset.sum_congr rfl
    intro Q member
    have nonzero : (Q : G) ≠ 0 := fun zero =>
      (Finset.mem_erase.mp member).1 (Subtype.ext zero)
    simp only [ite_eq_right nonzero]
  rw [left] at paired
  simpa only [masked, ite_eq_right (half_point_nonzero point d order _)] using paired

theorem actual_velu_curve_eq_full_sum_target
    {F : Type*} [Field F] [CharZero F] [DecidableEq F]
    (a b : F) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄F).toAffine.Point)
    (d : Nat) (order : addOrderOf point = 2 * d + 1)
    [Fintype (AddSubgroup.zmultiples point)] :
    veluCurve (shortCurve a b) (AddSubgroup.zmultiples point) =
      shortCurve
        (a - 5 * ∑ Q ∈ (Finset.univ : Finset (AddSubgroup.zmultiples point)).erase 0,
          (3 * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) ^ 2 + a))
        (b - 7 * ∑ Q ∈ (Finset.univ : Finset (AddSubgroup.zmultiples point)).erase 0,
          (5 * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) ^ 3 +
            3 * a * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) + 2 * b)) := by
  have raw := actual_velu_curve_eq_root_sum_target_at_limit
    a b point d 7 (by decide) order (by norm_num)
    (by intro i bound; exact_mod_cast (by omega : i + 1 ≠ 0))
  let roots := (Finset.univ.toList : List (Fin d)).map
    (fun i => Point.xCoord (halfPoint point d i))
  have powers (n : Nat) : (roots.map (· ^ n)).sum =
      ∑ i : Fin d, Point.xCoord (halfPoint point d i) ^ n := by
    simp [roots, List.map_map]
  have rootSum : roots.sum = ∑ i : Fin d, Point.xCoord (halfPoint point d i) := by
    simp [roots]
  have second := cyclic_nonzero_sum point d order
    (fun Q => 3 * Point.xCoord Q ^ 2 + a) (by intro Q; rw [Point.xCoord_neg])
  have third := cyclic_nonzero_sum point d order
    (fun Q => 5 * Point.xCoord Q ^ 3 + 3 * a * Point.xCoord Q + 2 * b)
    (by intro Q; rw [Point.xCoord_neg])
  have secondHalf :
      2 * (∑ i : Fin d, (3 * Point.xCoord (halfPoint point d i) ^ 2 + a)) =
        6 * (roots.map (· ^ 2)).sum + 2 * a * (d : F) := by
    rw [powers 2]
    simp only [Finset.sum_add_distrib, ← Finset.mul_sum, Finset.sum_const,
      Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
    ring
  have thirdHalf :
      2 * (∑ i : Fin d,
        (5 * Point.xCoord (halfPoint point d i) ^ 3 +
          3 * a * Point.xCoord (halfPoint point d i) + 2 * b)) =
        10 * (roots.map (· ^ 3)).sum + 6 * a * roots.sum + 4 * b * (d : F) := by
    rw [powers 3, rootSum]
    simp only [Finset.sum_add_distrib, ← Finset.mul_sum, Finset.sum_const,
      Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
    ring
  rw [secondHalf] at second
  rw [thirdHalf] at third
  simpa only [second, third] using raw

theorem actual_velu_curve_eq_prime_full_sum_target
    {F : Type*} [Field F] [CharZero F] [DecidableEq F]
    (a b : F) [(shortCurve a b).IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] (large : 2 < ell)
    (H : AddSubgroup ((shortCurve a b)⁄F).toAffine.Point) [Fintype H]
    (card : Nat.card H = ell) :
    veluCurve (shortCurve a b) H = shortCurve
      (a - 5 * ∑ Q ∈ (Finset.univ : Finset H).erase 0,
        (3 * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) ^ 2 + a))
      (b - 7 * ∑ Q ∈ (Finset.univ : Finset H).erase 0,
        (5 * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) ^ 3 +
          3 * a * Point.xCoord (Q : ((shortCurve a b)⁄F).toAffine.Point) + 2 * b)) := by
  obtain ⟨point, generates, order⟩ := generator_of_prime_card ell H card
  obtain ⟨d, shape⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
  have oddShape : ell = 2 * d + 1 := by omega
  subst H
  exact actual_velu_curve_eq_full_sum_target a b point d (order.trans oddShape)

end Cryptopals.SEAVeluCyclicFullSums59
