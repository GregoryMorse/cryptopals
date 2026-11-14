import CompressionMinima

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionMinima

variable {α σ : Type} [LinearOrder σ]

theorem middle_mem_take (before after : List α) (item : α) (cap : Nat)
    (notEarlier : item ∉ before) :
    item ∈ (before ++ item :: after).take cap ↔ before.length < cap := by
  by_cases fits : before.length < cap
  · constructor
    · intro _
      exact fits
    · intro _
      rw [List.take_append]
      have positive : 0 < cap - before.length := by omega
      have head : item ∈ (item :: after).take (cap - before.length) := by
        cases remaining : cap - before.length with
        | zero => omega
        | succ remaining => simp
      exact List.mem_append.mpr (Or.inr head)
  · have full : cap ≤ before.length := by omega
    rw [List.take_append_of_le_length full]
    constructor
    · intro present
      exact False.elim (notEarlier (List.mem_of_mem_take present))
    · intro impossible
      omega

theorem minima_middle (score : α → σ) (before after : List α) (item : α) :
    atScore score (score item) (before ++ item :: after) =
      atScore score (score item) before ++ item :: atScore score (score item) after := by
  simp [atScore]

/-- Exact rank condition on the first occurrence of the candidate. -/
theorem reference_membership_at_first (score : α → σ) (before after : List α)
    (item : α) (cap : Nat) (notEarlier : item ∉ before) :
    item ∈ reference score cap (before ++ item :: after) ↔
      (∀ candidate ∈ before ++ item :: after, score item ≤ score candidate) ∧
      (atScore score (score item) before).length < cap := by
  have distinct : item ∉ atScore score (score item) before := by
    intro present
    exact notEarlier (List.mem_filter.mp present).1
  constructor
  · intro selected
    have lower := (reference_minimum score cap _ item selected).2
    have computed := minimum_of_spec score (before ++ item :: after) (score item)
      ⟨item, by simp, rfl⟩ lower
    have middle := selected
    simp only [reference, computed, minima_middle] at middle
    exact ⟨lower, (middle_mem_take _ _ item cap distinct).mp middle⟩
  · rintro ⟨lower, rank⟩
    have computed := minimum_of_spec score (before ++ item :: after) (score item)
      ⟨item, by simp, rfl⟩ lower
    simp only [reference, computed, minima_middle]
    exact (middle_mem_take _ _ item cap distinct).mpr rank

theorem reference_empty_iff (score : α → σ) (cap : Nat) (positive : 0 < cap) (items : List α) :
    reference score cap items = [] ↔ items = [] := by
  constructor
  · intro empty
    cases computed : minimum score items with
    | none => exact (minimum_none score items).mp computed
    | some best =>
        have known := minimum_spec score items best computed
        obtain ⟨item, member, same⟩ := known.1
        have present : item ∈ atScore score best items := by simp [atScore, member, same]
        have nonempty : atScore score best items ≠ [] := by intro impossible; simp [impossible] at present
        have emptyTake : (atScore score best items).take cap = [] := by
          simpa only [reference, computed] using empty
        have lengths := congrArg List.length emptyTake
        simp only [List.length_take, List.length_nil] at lengths
        have nonzero : 0 < (atScore score best items).length := List.length_pos_iff.mpr nonempty
        omega
  · intro empty
    simp [reference, minimum, empty]

theorem retains_all_if_fits (score : α → σ) (cap : Nat) (items : List α) (best : σ)
    (computed : minimum score items = some best) (fits : (atScore score best items).length ≤ cap) :
    reference score cap items = atScore score best items := by
  simp only [reference, computed, List.take_of_length_le fits]

theorem every_minimum_retained_if_fits (score : α → σ) (cap : Nat) (items : List α)
    (best : σ) (computed : minimum score items = some best)
    (fits : (atScore score best items).length ≤ cap) (item : α)
    (present : item ∈ items) (same : score item = best) : item ∈ reference score cap items := by
  rw [retains_all_if_fits score cap items best computed fits]
  simp [atScore, present, same]

theorem ninth_tied_candidate_lost :
    8 ∉ reference (fun _ : Nat => (0 : Nat)) 8 (List.range 9) ∧
      (∀ item ∈ List.range 9, (0 : Nat) ≤ 0) := by decide +kernel

theorem first_eight_tied_candidates :
    reference (fun _ : Nat => (0 : Nat)) 8 (List.range 9) = List.range 8 := by decide +kernel

end Cryptopals.CompressionMinima
