import CompressionLengthModel
import CompressionFixtureChecks

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionSeparation

open CompressionMinima CompressionFixtureChecks

def channelProfile (cbc : Bool) (profile : List Nat) : List Nat :=
  profile.map fun length => if cbc then (length / 16 + 1) * 16 else length

theorem total_strict_implies_score_strict (left right : List Nat) (less : left.sum < right.sum) :
    CompressionScore.manualScore left < CompressionScore.manualScore right := by
  rw [CompressionScore.score_routes_agree, CompressionScore.score_routes_agree]
  exact List.Lex.rel less

theorem checked_profile_score_strict (cbc : Bool) (position : Nat) (row : Row)
    (accepted : checkRow cbc position row = true) (entry : List Nat × Nat)
    (present : entry ∈ row.zipIdx) (different : entry.2 ≠ position) :
    CompressionScore.manualScore (channelProfile cbc (winner row position)) <
      CompressionScore.manualScore (channelProfile cbc entry.1) :=
  total_strict_implies_score_strict _ _ ((checked_row_sound cbc position row accepted).2 entry present different)

variable {α σ : Type} [LinearOrder σ]

theorem filter_unique (items : List α) (accept : α → Bool) (target : α)
    (unique : ∀ item, accept item = true ↔ item = target)
    (nodup : items.Nodup) (present : target ∈ items) : items.filter accept = [target] := by
  induction items with
  | nil => simp at present
  | cons first rest ih =>
      have distinct := List.nodup_cons.mp nodup
      by_cases same : first = target
      · subst first
        have empty : rest.filter accept = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro item member accepted
          have equal := (unique item).mp accepted
          exact distinct.1 (equal ▸ member)
        simp [(unique target).mpr rfl, empty]
      · have rejected : accept first = false := by
          cases result : accept first with
          | false => rfl
          | true => exact False.elim (same ((unique first).mp result))
        have later : target ∈ rest := (List.mem_cons.mp present).resolve_left (Ne.symm same)
        simp [rejected, ih distinct.2 later]

theorem unique_best_reference [DecidableEq α] (score : α → σ) (cap : Nat) (items : List α)
    (target : α) (positive : 0 < cap) (nodup : items.Nodup) (present : target ∈ items)
    (unique : ∀ item ∈ items, item ≠ target → score target < score item) :
    reference score cap items = [target] := by
  have lower : ∀ item ∈ items, score target ≤ score item := by
    intro item member
    by_cases same : item = target
    · simp [same]
    · exact le_of_lt (unique item member same)
  have computed := minimum_of_spec score items (score target) ⟨target, present, rfl⟩ lower
  have filtered : atScore score (score target) items = [target] := by
    let accept := fun item => decide (item ∈ items ∧ score item = score target)
    have accepting : ∀ item, accept item = true ↔ item = target := by
      intro item
      constructor
      · intro accepted
        have known : item ∈ items ∧ score item = score target := of_decide_eq_true accepted
        by_cases found : item = target
        · exact found
        · have impossible := unique item known.1 found
          rw [known.2] at impossible
          exact False.elim (lt_irrefl _ impossible)
      · intro same
        subst item
        simp [accept, present]
    have singleton := filter_unique items accept target accepting nodup present
    have sameFilter : items.filter accept = atScore score (score target) items := by
      apply List.filter_congr
      intro item member
      simp [accept, member]
    exact sameFilter.symm.trans singleton
  have fits : ([target] : List α).length ≤ cap := by simp; omega
  simp only [reference, computed, filtered, List.take_of_length_le fits]

theorem unique_best_permutation [DecidableEq α] (score : α → σ) (cap : Nat)
    (items reordered : List α) (target : α) (positive : 0 < cap)
    (permutation : reordered.Perm items) (nodup : items.Nodup) (present : target ∈ items)
    (unique : ∀ item ∈ items, item ≠ target → score target < score item) :
    reference score cap reordered = [target] := by
  apply unique_best_reference score cap reordered target positive (permutation.nodup_iff.mpr nodup)
    (permutation.mem_iff.mpr present)
  intro item member different
  exact unique item (permutation.mem_iff.mp member) different

theorem tied_reordering_changes_cutoff :
    (List.range 9).reverse.Perm (List.range 9) ∧
      8 ∈ reference (fun _ : Nat => (0 : Nat)) 8 (List.range 9).reverse ∧
      8 ∉ reference (fun _ : Nat => (0 : Nat)) 8 (List.range 9) := by decide +kernel

end Cryptopals.CompressionSeparation
