import SEAThreeEtaAlgebraicNorm

set_option autoImplicit false

/-! A chosen basis of actual geometric 3-torsion indexes every cyclic
source kernel by `Option (ZMod 3)`. The choice is noncanonical; the norm
identity itself is independent of it. -/
namespace Cryptopals.SEAThreeEtaIndexedNorm

open Polynomial
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection
open Cryptopals.SEAThreeEtaAlgebraicNorm
open Cryptopals.SEAPrimeCyclicSubgroups
open TauCeti.Isogeny

-- Local finite instances are needed to compare the two line counts.
set_option linter.style.haveILetI false in
theorem toTorsionLine_surjective
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    Function.Surjective
      (toTorsionLine (G := (shortModel A B).toAffine.Point)) := by
  classical
  haveI : Finite (OrderThreeLines (shortModel A B).toAffine.Point) :=
    curve_order_three_lines_finite (shortModel A B) three
  letI : Fintype (OrderThreeLines (shortModel A B).toAffine.Point) :=
    Fintype.ofFinite _
  have torsionCard := curve_torsion_three_line_card_four
    (shortModel A B) three
  haveI : Finite (OrderThreeLines
      (AddSubgroup.torsionBy (shortModel A B).toAffine.Point (3 : ℤ))) :=
    Nat.finite_of_card_ne_zero (by rw [torsionCard]; decide)
  letI : Fintype (OrderThreeLines
      (AddSubgroup.torsionBy (shortModel A B).toAffine.Point (3 : ℤ))) :=
    Fintype.ofFinite _
  have sourceCard := curve_order_three_line_card_four
    A B two three notZero not1728
  by_contra notSurjective
  have strict := Fintype.card_lt_of_injective_not_surjective
    (toTorsionLine (G := (shortModel A B).toAffine.Point))
    toTorsionLine_injective notSurjective
  simp only [Nat.card_eq_fintype_card] at sourceCard torsionCard
  omega

noncomputable def curveLineTorsionEquiv
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    OrderThreeLines (shortModel A B).toAffine.Point ≃
      OrderThreeLines (AddSubgroup.torsionBy
        (shortModel A B).toAffine.Point (3 : ℤ)) :=
  Equiv.ofBijective toTorsionLine
    ⟨toTorsionLine_injective,
      toTorsionLine_surjective A B two three notZero not1728⟩

/-- The basis choice shared by the indexed eta norm and its Frobenius
matrix. The norm itself is independent of this noncanonical choice. -/
noncomputable def chosenTorsionBasis
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (three : (3 : F) ≠ 0) :
    AddSubgroup.torsionBy (shortModel A B).toAffine.Point (3 : ℤ) ≃+
      ZMod 3 × ZMod 3 := by
  let e := Classical.choice ((shortModel A B).torsion_addEquiv_prod 3 three)
  convert e

noncomputable def optionLineEquiv
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    Option (ZMod 3) ≃
      OrderThreeLines (shortModel A B).toAffine.Point := by
  classical
  exact ((coordinateLineEquiv (F := ZMod 3)).trans
    zmodLineEquiv.symm).trans
      ((orderThreeLineEquiv (chosenTorsionBasis A B three)).symm.trans
        (curveLineTorsionEquiv A B two three notZero not1728).symm)

-- The local finite instance is needed to reindex the subgroup product.
set_option linter.style.haveILetI false
/-- The generic level-three eta norm in the Atkin host's projective
index shape. The equivalence records the chosen torsion basis. -/
theorem indexed_generic_eta_norm
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    relationFiber (shortModel A B).j =
      ∏ s : Option (ZMod 3),
        (X - C (etaOfLine A B two three notZero not1728
          (optionLineEquiv A B two three notZero not1728 s)).1) := by
  classical
  haveI : Finite (OrderThreeLines (shortModel A B).toAffine.Point) :=
    curve_order_three_lines_finite (shortModel A B) three
  letI : Fintype (OrderThreeLines (shortModel A B).toAffine.Point) :=
    Fintype.ofFinite _
  calc
    relationFiber (shortModel A B).j =
        ∏ᶠ L : OrderThreeLines (shortModel A B).toAffine.Point,
          (X - C (etaOfLine A B two three notZero not1728 L).1) :=
      generic_eta_norm A B two three notZero not1728
    _ = ∏ s : Option (ZMod 3),
          (X - C (etaOfLine A B two three notZero not1728
            (optionLineEquiv A B two three notZero not1728 s)).1) := by
      rw [finprod_eq_prod_of_fintype]
      symm
      apply Fintype.prod_equiv
        (optionLineEquiv A B two three notZero not1728)
      intro s
      rfl

set_option linter.style.haveILetI true

/-- The finite-base-field form has exactly the polynomial and
`Option (ZMod 3)` indexing consumed by the Atkin norm premise. -/
theorem base_field_indexed_eta_norm
    {K F : Type*} [Field K] [Field F] [IsAlgClosed F]
    [Algebra K F] [DecidableEq F]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K F a)
      (algebraMap K F b)).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel (algebraMap K F a)
      (algebraMap K F b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K F a)
      (algebraMap K F b)).j ≠ 1728) :
    (relationFiber (shortModel a b).j).map (algebraMap K F) =
      ∏ s : Option (ZMod 3),
        (X - C (etaOfLine (algebraMap K F a)
          (algebraMap K F b) two three notZero not1728
          (optionLineEquiv _ _ two three notZero not1728 s)).1) := by
  have jbase : algebraMap K F (shortModel a b).j =
      (shortModel (algebraMap K F a) (algebraMap K F b)).j := by
    simpa only [shortModel_map] using
      ((shortModel a b).map_j (algebraMap K F)).symm
  rw [relationFiber_map, jbase]
  exact indexed_generic_eta_norm _ _ two three notZero not1728

end Cryptopals.SEAThreeEtaIndexedNorm
