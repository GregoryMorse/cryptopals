import KeySelectionGeometry61
import Mathlib.Algebra.Field.ZMod
import Mathlib.Data.Finset.Card
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionChoice61
open KeySelectionGeometry61

variable {F G : Type} [Field F] [DecidableEq F] [AddCommGroup G] [Module F G] [DecidableEq G]

abbrev Good (u v : F) (point originalBase originalPublic : G) (chosen : F) : Prop :=
  chosen ≠ 0 ∧ coefficient u v chosen ≠ 0 ∧
    selectedBase u v point chosen ≠ originalBase ∧ selectedPublic u v point chosen ≠ originalPublic

/-- At most three scalars are excluded when the message coefficient is
nonzero: one zero denominator, one unchanged generator and one unchanged
public point. Four distinct nonzero scalars therefore suffice. -/
theorem four_candidates_suffice (u v : F) (point originalBase originalPublic : G)
    (uNonzero : u ≠ 0) (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0)
    (candidates : Finset F) (size : 3 < candidates.card) (nonzero : ∀ value ∈ candidates, value ≠ 0) :
    ∃ chosen ∈ candidates, Good u v point originalBase originalPublic chosen := by
  let denominator := candidates.filter fun value => coefficient u v value = 0
  let unchangedBase := candidates.filter fun value => selectedBase u v point value = originalBase
  let unchangedPublic := candidates.filter fun value =>
    coefficient u v value ≠ 0 ∧ selectedPublic u v point value = originalPublic
  have denominatorSize : denominator.card ≤ 1 := by
    apply Finset.card_le_one.mpr
    intro left leftMember right rightMember
    exact coefficient_zero_unique u v left right vNonzero
      (Finset.mem_filter.mp leftMember).2 (Finset.mem_filter.mp rightMember).2
  have baseSize : unchangedBase.card ≤ 1 := by
    apply Finset.card_le_one.mpr
    intro left leftMember right rightMember
    exact selected_base_injective u v point vNonzero pointNonzero
      ((Finset.mem_filter.mp leftMember).2.trans (Finset.mem_filter.mp rightMember).2.symm)
  have publicSize : unchangedPublic.card ≤ 1 := by
    apply Finset.card_le_one.mpr
    intro left leftMember right rightMember
    have leftData := (Finset.mem_filter.mp leftMember).2
    have rightData := (Finset.mem_filter.mp rightMember).2
    exact selected_public_injective u v point uNonzero pointNonzero left right
      leftData.1 rightData.1 (leftData.2.trans rightData.2.symm)
  by_contra absent
  have covered : candidates ⊆ denominator ∪ unchangedBase ∪ unchangedPublic := by
    intro chosen member
    by_cases invalid : coefficient u v chosen = 0
    · exact Finset.mem_union_left _ (Finset.mem_union_left _ (Finset.mem_filter.mpr ⟨member,invalid⟩))
    · by_cases sameBase : selectedBase u v point chosen = originalBase
      · exact Finset.mem_union_left _ (Finset.mem_union_right _ (Finset.mem_filter.mpr ⟨member,sameBase⟩))
      · have samePublic : selectedPublic u v point chosen = originalPublic := by
          by_contra changed
          exact absent ⟨chosen,member,nonzero chosen member,invalid,sameBase,changed⟩
        exact Finset.mem_union_right _ (Finset.mem_filter.mpr ⟨member,invalid,samePublic⟩)
  have unionBound := (Finset.card_union_le (denominator ∪ unchangedBase) unchangedPublic).trans
    (Nat.add_le_add_right (Finset.card_union_le denominator unchangedBase) _)
  have all := (Finset.card_le_card covered).trans unionBound
  omega

section PrimeField
variable (q : Nat) [Fact q.Prime]
variable {H : Type} [AddCommGroup H] [Module (ZMod q) H] [DecidableEq H]

noncomputable def candidates : Finset (ZMod q) := (Finset.range 4).image (fun index => ((index+1 : Nat) : ZMod q))

theorem candidate_card (large : 4 < q) : (candidates q).card = 4 := by
  unfold candidates
  rw [Finset.card_image_iff.mpr]
  · exact Finset.card_range 4
  · intro left leftMember right rightMember same
    have leftBound : left+1 < q := by have small := Finset.mem_range.mp leftMember; omega
    have rightBound : right+1 < q := by have small := Finset.mem_range.mp rightMember; omega
    have values := congrArg ZMod.val same
    simp only [ZMod.val_natCast] at values
    rw [Nat.mod_eq_of_lt leftBound, Nat.mod_eq_of_lt rightBound] at values
    omega

theorem candidate_nonzero (large : 4 < q) (value : ZMod q) (member : value ∈ candidates q) : value ≠ 0 := by
  obtain ⟨index, within, rfl⟩ := Finset.mem_image.mp member
  have bound : index+1 < q := by have small := Finset.mem_range.mp within; omega
  intro zero
  have values := congrArg ZMod.val zero
  simp only [ZMod.val_natCast, ZMod.val_zero] at values
  rw [Nat.mod_eq_of_lt bound] at values
  omega

/-- Actual four-entry first-match program. The result is an index, not a
caller-provided successful scalar or inverse certificate. -/
noncomputable def choose (u v : ZMod q) (point originalBase originalPublic : H) : Option Nat :=
  (List.range 4).find? fun index => decide
    (Good u v point originalBase originalPublic ((index+1 : Nat) : ZMod q))

theorem choose_complete (large : 4 < q) (u v : ZMod q) (point originalBase originalPublic : H)
    (uNonzero : u ≠ 0) (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0) :
    ∃ index, choose q u v point originalBase originalPublic = some index ∧ index < 4 ∧
      Good u v point originalBase originalPublic ((index+1 : Nat) : ZMod q) := by
  obtain ⟨chosen, member, good⟩ := four_candidates_suffice u v point originalBase originalPublic
    uNonzero vNonzero pointNonzero (candidates q) (by rw [candidate_card q large]; decide)
    (candidate_nonzero q large)
  obtain ⟨index, inRange, same⟩ := Finset.mem_image.mp member
  have hasAnswer : choose q u v point originalBase originalPublic ≠ none := by
    intro empty
    have rejected := (List.find?_range_eq_none.mp empty) index (Finset.mem_range.mp inRange)
    have valid : Good u v point originalBase originalPublic ((index+1 : Nat) : ZMod q) := by rw [same]; exact good
    have accepted : decide (Good u v point originalBase originalPublic ((index+1 : Nat) : ZMod q)) = true :=
      decide_eq_true_eq.mpr valid
    rw [accepted] at rejected
    cases rejected
  cases found : choose q u v point originalBase originalPublic with
  | none => exact (hasAnswer found).elim
  | some result =>
      have sound := List.find?_range_eq_some.mp found
      exact ⟨result,rfl,List.mem_range.mp sound.2.1,of_decide_eq_true sound.1⟩

end PrimeField
end Cryptopals.KeySelectionChoice61
