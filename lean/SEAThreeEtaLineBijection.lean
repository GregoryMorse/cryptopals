import SEAThreeOrderThreeLines
import SEAThreeEtaLineClassification
import SEAThreeEtaGenericRoots

set_option autoImplicit false

/-! Generic geometric eta roots classify actual order-three source lines.
The finite cardinality argument closes surjectivity after the constructive
root-to-kernel and injectivity theorems. -/
namespace Cryptopals.SEAThreeEtaLineBijection

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeEtaGenericRoots
open Cryptopals.SEAThreeEtaLineClassification
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeEtaGenericLine
open Cryptopals.SEAThreeEtaLineEquation
open Cryptopals.SEAThreeEtaKernelChoice
open Cryptopals.SEAThreeKernelTransport
open WeierstrassCurve.Affine

private theorem root_eval
    {F : Type*} [Field F] (j : F)
    (h : (relationFiber j).rootSet F) :
    (relationFiber j).eval h.1 = 0 :=
  ((relation_fiber_monic j).mem_rootSet).mp h.2

noncomputable def etaRootLine
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (h : (relationFiber (shortModel A B).j).rootSet F) :
    OrderThreeLines (shortModel A B).toAffine.Point := by
  classical
  let witness := eta_root_has_unique_line A B h.1 two three notZero not1728
    (root_eval _ h)
  let K := Classical.choose witness
  have represented : Represents A B h.1 K := (Classical.choose_spec witness).1
  refine ⟨K, ?_⟩
  obtain ⟨P, order, equal⟩ :=
    represents_has_order_three_generator A B h.1 K represented
  rw [equal, Nat.card_zmultiples, order]

theorem etaRootLine_represents
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (h : (relationFiber (shortModel A B).j).rootSet F) :
    Represents A B h.1 (etaRootLine A B two three notZero not1728 h).1 := by
  classical
  unfold etaRootLine
  simpa only using (Classical.choose_spec
    (eta_root_has_unique_line A B h.1 two three notZero not1728
      (root_eval _ h))).1

theorem etaRootLine_injective
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    Function.Injective (etaRootLine A B two three notZero not1728) := by
  intro h₁ h₂ equal
  apply Subtype.ext
  exact represents_injective A B h₁.1 h₂.1
    (etaRootLine A B two three notZero not1728 h₁).1
    two three notZero (root_eval _ h₁)
    (etaRootLine_represents A B two three notZero not1728 h₁)
    (by simpa only [equal] using
      etaRootLine_represents A B two three notZero not1728 h₂)

theorem etaRootLine_surjective
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    Function.Surjective (etaRootLine A B two three notZero not1728) := by
  classical
  haveI : Finite (OrderThreeLines (shortModel A B).toAffine.Point) :=
    curve_order_three_lines_finite (shortModel A B) three
  letI : Fintype (OrderThreeLines (shortModel A B).toAffine.Point) :=
    Fintype.ofFinite _
  have sourceCard : Fintype.card
      ((relationFiber (shortModel A B).j).rootSet F) = 4 :=
    generic_fiber_four_distinct_roots _ three notZero not1728
  have targetCard : Fintype.card
      (OrderThreeLines (shortModel A B).toAffine.Point) ≤ 4 := by
    simpa only [Nat.card_eq_fintype_card] using
      curve_order_three_line_card_le_four (shortModel A B) three
  by_contra notSurjective
  have strict := Fintype.card_lt_of_injective_not_surjective
    (etaRootLine A B two three notZero not1728)
    (etaRootLine_injective A B two three notZero not1728) notSurjective
  omega

noncomputable def etaRootLineEquiv
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    (relationFiber (shortModel A B).j).rootSet F ≃
      OrderThreeLines (shortModel A B).toAffine.Point :=
  Equiv.ofBijective (etaRootLine A B two three notZero not1728)
    ⟨etaRootLine_injective A B two three notZero not1728,
      etaRootLine_surjective A B two three notZero not1728⟩

theorem curve_order_three_line_card_four
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    Nat.card (OrderThreeLines (shortModel A B).toAffine.Point) = 4 := by
  rw [← Nat.card_congr
    (etaRootLineEquiv A B two three notZero not1728)]
  simpa only [Nat.card_eq_fintype_card] using
    generic_fiber_four_distinct_roots _ three notZero not1728

theorem every_order_three_line_has_unique_eta
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point) :
    ∃! h : (relationFiber (shortModel A B).j).rootSet F,
      Represents A B h.1 L.1 := by
  obtain ⟨h, equal⟩ :=
    etaRootLine_surjective A B two three notZero not1728 L
  refine ⟨h, ?_, ?_⟩
  · rw [← congrArg Subtype.val equal]
    exact etaRootLine_represents A B two three notZero not1728 h
  · intro h' represented
    apply Subtype.ext
    exact (represents_injective A B h.1 h'.1 L.1 two three notZero
      (root_eval _ h)
      (by rw [← congrArg Subtype.val equal]
          exact etaRootLine_represents A B two three notZero not1728 h)
      represented).symm

/-- The inverse eta value is a rational expression in the abscissa of
either nonzero point on the cyclic kernel. The denominator is proved
nonzero on every generic represented line. -/
theorem eta_of_order_three_line_abscissa
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point) :
    ∃ h : (relationFiber (shortModel A B).j).rootSet F,
      ∃ P : (shortModel A B).toAffine.Point,
        Represents A B h.1 L.1 ∧
        addOrderOf P = 3 ∧ L.1 = AddSubgroup.zmultiples P ∧
        A + 3 * (P.xRep 0) ^ 2 ≠ 0 ∧
        h.1 = -(9 * (3 * A + (P.xRep 0) ^ 2)) /
          (A + 3 * (P.xRep 0) ^ 2) := by
  obtain ⟨h, represented, _⟩ :=
    every_order_three_line_has_unique_eta A B two three notZero not1728 L
  obtain ⟨t, C, cube, model, line⟩ := represented
  let P := sourceOrigin (shortModel A B) t C model
  have represented' : Represents A B h.1 L.1 :=
    ⟨t, C, cube, model, line⟩
  have xEq : P.xRep 0 = (C⁻¹).r := by
    simp [P, sourceOrigin_xRep]
  have nonzero := eta_root_tate_parameter_nonzero
    A B h.1 t three notZero (root_eval _ h) cube
  refine ⟨h, P, represented',
    sourceOrigin_order_three (shortModel A B) t C model,
    line, ?_, ?_⟩
  · rw [xEq]
    exact source_eta_denominator_nonzero A B t C two three nonzero model
  · rw [xEq]
    have denom := source_eta_denominator_nonzero
      A B t C two three nonzero model
    apply (eq_div_iff denom).2
    have equation := source_eta_equation A B t h.1 C two three cube model
    linear_combination equation

/-- Any nonzero member of the line gives the same eta coordinate. This
form is suitable for transporting the value through a point-map action. -/
theorem eta_formula_of_nonzero_line_member
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point)
    (Q : (shortModel A B).toAffine.Point)
    (member : Q ∈ L.1) (nonzero : Q ≠ 0) :
    ∃ h : (relationFiber (shortModel A B).j).rootSet F,
      Represents A B h.1 L.1 ∧
        A + 3 * (Q.xRep 0) ^ 2 ≠ 0 ∧
        h.1 = -(9 * (3 * A + (Q.xRep 0) ^ 2)) /
          (A + 3 * (Q.xRep 0) ^ 2) := by
  obtain ⟨h, P, represented, order, line, denominator, formula⟩ :=
    eta_of_order_three_line_abscissa A B two three notZero not1728 L
  have sameX : Q.xRep 0 = P.xRep 0 := by
    rw [line] at member
    rcases (order_three_zmultiples_members P Q order).mp member with
      zero | same | opposite
    · exact (nonzero zero).elim
    · rw [same]
    · rw [opposite]
      exact congrArg (fun v : Fin 2 → F => v 0) (Point.xRep_neg P)
  exact ⟨h, represented, by rw [sameX]; exact denominator,
    by rw [sameX]; exact formula⟩

/-- The canonical eta coordinate of an actual generic order-three line. -/
noncomputable def etaOfLine
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point) :
    (relationFiber (shortModel A B).j).rootSet F :=
  (etaRootLineEquiv A B two three notZero not1728).symm L

theorem etaOfLine_represents
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point) :
    Represents A B (etaOfLine A B two three notZero not1728 L).1 L.1 := by
  have equal := (etaRootLineEquiv A B two three notZero not1728).apply_symm_apply L
  rw [← congrArg Subtype.val equal]
  exact etaRootLine_represents A B two three notZero not1728
    (etaOfLine A B two three notZero not1728 L)

theorem etaOfLine_formula_of_nonzero_member
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (L : OrderThreeLines (shortModel A B).toAffine.Point)
    (Q : (shortModel A B).toAffine.Point)
    (member : Q ∈ L.1) (nonzero : Q ≠ 0) :
    A + 3 * (Q.xRep 0) ^ 2 ≠ 0 ∧
      (etaOfLine A B two three notZero not1728 L).1 =
        -(9 * (3 * A + (Q.xRep 0) ^ 2)) /
          (A + 3 * (Q.xRep 0) ^ 2) := by
  obtain ⟨h, represented, denominator, formula⟩ :=
    eta_formula_of_nonzero_line_member A B two three
      notZero not1728 L Q member nonzero
  have equal : h = etaOfLine A B two three notZero not1728 L := by
    apply Subtype.ext
    exact represents_injective A B h.1
      (etaOfLine A B two three notZero not1728 L).1 L.1
      two three notZero (root_eval _ h) represented
      (etaOfLine_represents A B two three notZero not1728 L)
  exact ⟨denominator, by rw [← equal]; exact formula⟩

end Cryptopals.SEAThreeEtaLineBijection
