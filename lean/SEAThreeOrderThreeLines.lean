import SEAPrimeLineExhaustive
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.MulByInt.Torsion.Structure
import Mathlib.Algebra.Group.Subgroup.Map

set_option autoImplicit false

/-! Counting actual geometric cyclic order-three subgroups through the
rank-two structure of prime-to-characteristic elliptic-curve torsion. -/
namespace Cryptopals.SEAThreeOrderThreeLines



open Cryptopals.SEAPrimeCyclicSubgroups
open Cryptopals.SEAPrimeLineExhaustive
open TauCeti.Isogeny

abbrev OrderThreeLines (G : Type*) [AddGroup G] :=
  {K : AddSubgroup G // Nat.card K = 3}

noncomputable def zmodLineEquiv :
    OrderThreeLines (ZMod 3 × ZMod 3) ≃ ProjectiveLines (ZMod 3) where
  toFun K := ⟨K.1, prime_card_subgroup_is_line 3 K.1 K.2⟩
  invFun L := ⟨L.1, by
    obtain ⟨x, y, nonzero, equal⟩ := L.2
    rw [equal]
    exact prime_line_subgroup_card 3 x y nonzero⟩
  left_inv K := by cases K; rfl
  right_inv L := by cases L; rfl

theorem zmod_order_three_line_card :
    Nat.card (OrderThreeLines (ZMod 3 × ZMod 3)) = 4 := by
  rw [Nat.card_congr zmodLineEquiv]
  exact prime_projective_line_card 3

noncomputable def orderThreeLineEquiv
    {G H : Type*} [AddGroup G] [AddGroup H] (e : G ≃+ H) :
    OrderThreeLines G ≃ OrderThreeLines H :=
  Equiv.subtypeEquiv e.mapAddSubgroup (by
    intro K
    change Nat.card K = 3 ↔
      Nat.card (AddSubgroup.map (e : G →+ H) K) = 3
    rw [← Nat.card_congr (e.addSubgroupMap K).toEquiv])

theorem order_three_line_le_torsion
    {G : Type*} [AddCommGroup G]
    (K : AddSubgroup G) (hK : Nat.card K = 3) :
    K ≤ AddSubgroup.torsionBy G (3 : ℤ) := by
  intro P hP
  have killed : (3 : ℕ) • (⟨P, hP⟩ : K) = 0 := by
    rw [← hK]
    exact card_nsmul_eq_zero'
  have killedPoint : (3 : ℤ) • P = 0 := by
    have h := congrArg (fun q : K => (q : G)) killed
    exact (natCast_zsmul P 3).trans (by simpa using h)
  exact (Submodule.mem_torsionBy_iff _ _).mpr killedPoint

noncomputable def toTorsionLine
    {G : Type*} [AddCommGroup G] (L : OrderThreeLines G) :
    OrderThreeLines (AddSubgroup.torsionBy G (3 : ℤ)) :=
  ⟨L.1.addSubgroupOf (AddSubgroup.torsionBy G (3 : ℤ)), by
    rw [Nat.card_congr
      (AddSubgroup.addSubgroupOfEquivOfLe
        (order_three_line_le_torsion L.1 L.2)).toEquiv]
    exact L.2⟩

theorem toTorsionLine_injective
    {G : Type*} [AddCommGroup G] :
    Function.Injective (toTorsionLine (G := G)) := by
  intro K L equal
  apply Subtype.ext
  have equalSubgroups := congrArg Subtype.val equal
  have equalIntersections := AddSubgroup.addSubgroupOf_inj.mp equalSubgroups
  simpa [inf_eq_left.mpr (order_three_line_le_torsion K.1 K.2),
    inf_eq_left.mpr (order_three_line_le_torsion L.1 L.2)] using equalIntersections

theorem order_three_line_card_le_torsion
    {G : Type*} [AddCommGroup G]
    [Finite (OrderThreeLines (AddSubgroup.torsionBy G (3 : ℤ)))] :
    Nat.card (OrderThreeLines G) ≤
      Nat.card (OrderThreeLines (AddSubgroup.torsionBy G (3 : ℤ))) :=
  Nat.card_le_card_of_injective toTorsionLine toTorsionLine_injective

theorem curve_order_three_line_card_le_four
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (three : (3 : F) ≠ 0) :
    Nat.card (OrderThreeLines W.toAffine.Point) ≤ 4 := by
  obtain ⟨e⟩ := W.torsion_addEquiv_prod 3 three
  have e' : AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ) ≃+
      ZMod 3 × ZMod 3 := by convert e
  have hcard : Nat.card
      (OrderThreeLines (AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ))) = 4 := by
    rw [Nat.card_congr (orderThreeLineEquiv e')]
    exact zmod_order_three_line_card
  haveI : Finite (OrderThreeLines
      (AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ))) :=
    Nat.finite_of_card_ne_zero (by rw [hcard]; decide)
  exact (order_three_line_card_le_torsion (G := W.toAffine.Point)).trans_eq hcard

theorem curve_torsion_three_line_card_four
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (three : (3 : F) ≠ 0) :
    Nat.card (OrderThreeLines
      (AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ))) = 4 := by
  obtain ⟨e⟩ := W.torsion_addEquiv_prod 3 three
  have e' : AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ) ≃+
      ZMod 3 × ZMod 3 := by convert e
  rw [Nat.card_congr (orderThreeLineEquiv e')]
  exact zmod_order_three_line_card

theorem curve_order_three_lines_finite
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (W : WeierstrassCurve F) [W.IsElliptic]
    (three : (3 : F) ≠ 0) :
    Finite (OrderThreeLines W.toAffine.Point) := by
  obtain ⟨e⟩ := W.torsion_addEquiv_prod 3 three
  have e' : AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ) ≃+
      ZMod 3 × ZMod 3 := by convert e
  have : Finite (AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ)) :=
    Finite.of_injective e' e'.injective
  have : Finite (OrderThreeLines
      (AddSubgroup.torsionBy W.toAffine.Point (3 : ℤ))) := by
    unfold OrderThreeLines
    infer_instance
  exact Finite.of_injective toTorsionLine toTorsionLine_injective

end Cryptopals.SEAThreeOrderThreeLines
