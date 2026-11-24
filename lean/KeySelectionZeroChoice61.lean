import KeySelectionChoice61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionZeroChoice61

open KeySelectionGeometry61 KeySelectionChoice61

theorem two_choices_suffice
    {F G : Type} [Field F] [DecidableEq F] [AddCommGroup G]
    [Module F G] [DecidableEq G]
    (v : F) (point originalBase originalPublic : G)
    (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0)
    (oppositePoint : point = -(v • originalPublic))
    (differentPublic : -originalPublic ≠ originalPublic)
    (choices : Finset F) (size : 1 < choices.card)
    (nonzero : ∀ chosen ∈ choices, chosen ≠ 0) :
    ∃ chosen ∈ choices,
      Good 0 v point originalBase originalPublic chosen := by
  let unchangedBase := choices.filter fun chosen =>
    selectedBase 0 v point chosen = originalBase
  have baseSize : unchangedBase.card ≤ 1 := by
    apply Finset.card_le_one.mpr
    intro left leftMember right rightMember
    exact selected_base_injective 0 v point vNonzero pointNonzero
      ((Finset.mem_filter.mp leftMember).2.trans
        (Finset.mem_filter.mp rightMember).2.symm)
  by_contra absent
  have covered : choices ⊆ unchangedBase := by
    intro chosen member
    have chosenNonzero := nonzero chosen member
    have valid : coefficient (0 : F) v chosen ≠ 0 := by
      simp [coefficient, vNonzero, chosenNonzero]
    have publicChanged :
        selectedPublic 0 v point chosen ≠ originalPublic := by
      rw [oppositePoint,
        zero_coefficient_opposite_public v chosen originalPublic
          vNonzero chosenNonzero]
      exact differentPublic
    have baseSame : selectedBase 0 v point chosen = originalBase := by
      by_contra changed
      exact absent ⟨chosen, member, chosenNonzero, valid, changed, publicChanged⟩
    exact Finset.mem_filter.mpr ⟨member, baseSame⟩
  have bound := (Finset.card_le_card covered).trans baseSize
  omega

theorem choose_complete_zero
    (q : Nat) [Fact q.Prime] (large : 4 < q)
    {H : Type} [AddCommGroup H] [Module (ZMod q) H] [DecidableEq H]
    (v : ZMod q) (point originalBase originalPublic : H)
    (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0)
    (oppositePoint : point = -(v • originalPublic))
    (differentPublic : -originalPublic ≠ originalPublic) :
    ∃ index,
      choose q 0 v point originalBase originalPublic = some index ∧
      index < 4 ∧
      Good 0 v point originalBase originalPublic ((index + 1 : Nat) : ZMod q) := by
  have size : 1 < (candidates q).card := by
    rw [candidate_card q large]
    decide
  obtain ⟨chosen, member, good⟩ :=
    two_choices_suffice v point originalBase originalPublic vNonzero pointNonzero
      oppositePoint differentPublic (candidates q) size
      (candidate_nonzero q large)
  obtain ⟨index, inRange, same⟩ := Finset.mem_image.mp member
  have hasAnswer : choose q 0 v point originalBase originalPublic ≠ none := by
    intro empty
    have rejected := (List.find?_range_eq_none.mp empty) index
      (Finset.mem_range.mp inRange)
    have valid : Good 0 v point originalBase originalPublic
        ((index + 1 : Nat) : ZMod q) := by
      rw [same]
      exact good
    have accepted : decide (Good 0 v point originalBase originalPublic
        ((index + 1 : Nat) : ZMod q)) = true := decide_eq_true_eq.mpr valid
    rw [accepted] at rejected
    cases rejected
  cases found : choose q 0 v point originalBase originalPublic with
  | none => exact (hasAnswer found).elim
  | some result =>
      have sound := List.find?_range_eq_some.mp found
      exact ⟨result, rfl, List.mem_range.mp sound.2.1,
        of_decide_eq_true sound.1⟩

end Cryptopals.KeySelectionZeroChoice61
