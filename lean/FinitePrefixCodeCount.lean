import FinitePrefixBudget

set_option autoImplicit false

/-! Exact counts for a prefix-free family inside a finite word space.
Each head contributes the appropriate number of suffix completions. -/
namespace Cryptopals.FinitePrefixCodeCount

open FiniteStoppedWindow FinitePrefixBudget
open scoped BigOperators

variable {α Ω I : Type*} {total depth width : Nat}

def HeadMatches (head : Words α depth) (fits : depth ≤ total) (sample : Words α total) : Prop :=
  ∀ coordinate, sample (Fin.castLE fits coordinate) = head coordinate

private theorem head_matches_iff_window (head : Words α depth) (fits : depth ≤ total)
    (sample : Words α total) :
    HeadMatches head fits sample ↔ window sample 0 (by simpa only [Nat.zero_add] using fits) = head := by
  constructor
  · intro matched
    funext coordinate
    simpa only [window, Nat.zero_add, Fin.castLE] using matched coordinate
  · intro same coordinate
    simpa only [window, Nat.zero_add, Fin.castLE] using congrFun same coordinate

private theorem word_space_card (α : Type*) (length : Nat) : Nat.card (Words α length) = Nat.card α ^ length := by
  rw [Nat.card_fun, Nat.card_fin]

theorem head_count [Finite α] [Nonempty α] (head : Words α depth) (fits : depth ≤ total) :
    count (HeadMatches head fits) = Nat.card α ^ (total - depth) := by
  have startFits : 0 + depth ≤ total := by simpa only [Nat.zero_add] using fits
  let rule : PrefixRule α total depth := {
    start _ := 0
    fits _ := startFits
    history _ := True
    determined _ _ _ := ⟨rfl, Iff.rfl⟩ }
  have measured := stopped_window_count rule (fun candidate => candidate = head)
  change count (fun sample => True ∧ window sample 0 startFits = head) * Nat.card α ^ depth =
    count (fun _ : Words α total => True) * count (fun candidate : Words α depth => candidate = head) at measured
  have matchingCount : count (fun sample => True ∧ window sample 0 startFits = head) =
      count (HeadMatches head fits) := by
    refine Nat.card_congr (Equiv.subtypeEquivRight fun sample => ?_)
    simpa only [true_and] using (head_matches_iff_window head fits sample).symm
  have exactHead : count (fun candidate : Words α depth => candidate = head) = 1 :=
    Nat.card_eq_one_iff_exists.mpr ⟨⟨head, rfl⟩, fun other => Subtype.ext other.property⟩
  have fullCount : count (fun _ : Words α total => True) = Nat.card α ^ total :=
    (Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => True.intro)).trans (word_space_card α total)
  rw [matchingCount, fullCount, exactHead, mul_one] at measured
  have positive : 0 < Nat.card α ^ depth := pow_pos Nat.card_pos _
  apply mul_right_cancel₀ (ne_of_gt positive)
  calc
    _ = Nat.card α ^ total := measured
    _ = _ := by rw [← Nat.pow_add, Nat.sub_add_cancel fits]

theorem head_and_event_count [Finite α] [Nonempty α] (head : Words α depth) (fits : depth + width ≤ total)
    (event : Words α width → Prop) :
    count (fun sample => HeadMatches head (Nat.le_trans (Nat.le_add_right depth width) fits) sample ∧
      event (window sample depth fits)) = Nat.card α ^ (total - (depth + width)) * count event := by
  have headFits : depth ≤ total := (Nat.le_add_right depth width).trans fits
  let rule : PrefixRule α total width := {
    start _ := depth
    fits _ := fits
    history := HeadMatches head headFits
    determined before after agrees := by
      refine ⟨rfl, ?_⟩
      constructor
      · intro matched coordinate
        exact (agrees (Fin.castLE headFits coordinate) coordinate.isLt).symm.trans (matched coordinate)
      · intro matched coordinate
        exact (agrees (Fin.castLE headFits coordinate) coordinate.isLt).trans (matched coordinate) }
  have measured := stopped_window_count rule event
  change count (fun sample => HeadMatches head headFits sample ∧ event (window sample depth fits)) *
    Nat.card α ^ width = count (HeadMatches head headFits) * count event at measured
  rw [head_count head headFits] at measured
  have positive : 0 < Nat.card α ^ width := pow_pos Nat.card_pos _
  have powers : total - (depth + width) + width = total - depth := by omega
  apply mul_right_cancel₀ (ne_of_gt positive)
  calc
    _ = Nat.card α ^ (total - depth) * count event := measured
    _ = _ := by rw [mul_right_comm, ← Nat.pow_add, powers]

theorem disjoint_union_count [Finite Ω] [Fintype I] (event : I → Ω → Prop)
    (unique : ∀ sample first second, event first sample → event second sample → first = second) :
    count (fun sample => ∃ index, event index sample) = ∑ index, count (event index) := by
  let forget (matched : Σ index, {sample // event index sample}) : {sample // ∃ index, event index sample} :=
    ⟨matched.2.val, ⟨matched.1, matched.2.property⟩⟩
  have injective : Function.Injective forget := by
    rintro ⟨first, ⟨sample, firstMatch⟩⟩ ⟨second, ⟨other, secondMatch⟩⟩ equal
    have same : sample = other :=
      congrArg (fun value : {sample // ∃ index, event index sample} => value.val) equal
    subst other
    have sameIndex := unique sample first second firstMatch secondMatch
    subst second
    rfl
  have surjective : Function.Surjective forget := by
    rintro ⟨sample, ⟨index, matched⟩⟩
    exact ⟨⟨index, ⟨sample, matched⟩⟩, rfl⟩
  exact (Nat.card_congr (Equiv.ofBijective forget ⟨injective, surjective⟩).symm).trans Nat.card_sigma

structure PrefixCode (α I : Type*) where
  length : I → Nat
  head : (index : I) → Words α (length index)
  separates : ∀ first second, first ≠ second →
    ∃ coordinate : Fin (min (length first) (length second)),
      head first (Fin.castLE (min_le_left _ _) coordinate) ≠
        head second (Fin.castLE (min_le_right _ _) coordinate)

theorem matching_index_unique (code : PrefixCode α I) (sample : Words α total) (first second : I)
    (firstFits : code.length first ≤ total) (secondFits : code.length second ≤ total)
    (firstMatch : HeadMatches (code.head first) firstFits sample)
    (secondMatch : HeadMatches (code.head second) secondFits sample) : first = second := by
  by_contra different
  obtain ⟨coordinate, conflict⟩ := code.separates first second different
  have firstValue := firstMatch (Fin.castLE (min_le_left _ _) coordinate)
  have secondValue := secondMatch (Fin.castLE (min_le_right _ _) coordinate)
  exact conflict (firstValue.symm.trans secondValue)

theorem code_head_count [Finite α] [Nonempty α] [Fintype I] (code : PrefixCode α I)
    (fits : ∀ index, code.length index ≤ total) :
    count (fun sample => ∃ index, HeadMatches (code.head index) (fits index) sample) =
      ∑ index, Nat.card α ^ (total - code.length index) := by
  rw [disjoint_union_count _ (fun sample first second => matching_index_unique code sample first second
    (fits first) (fits second))]
  exact Finset.sum_congr rfl fun index _ => head_count (code.head index) (fits index)

theorem code_event_count [Finite α] [Nonempty α] [Fintype I] (code : PrefixCode α I) (widths : I → Nat)
    (fits : ∀ index, code.length index + widths index ≤ total)
    (event : (index : I) → Words α (widths index) → Prop) :
    count (fun sample => ∃ index,
      HeadMatches (code.head index) ((Nat.le_add_right _ _).trans (fits index)) sample ∧
        event index (window sample (code.length index) (fits index))) =
      ∑ index, Nat.card α ^ (total - (code.length index + widths index)) * count (event index) := by
  rw [disjoint_union_count _ (fun sample first second firstMatch secondMatch =>
    matching_index_unique code sample first second _ _ firstMatch.1 secondMatch.1)]
  exact Finset.sum_congr rfl fun index _ => head_and_event_count (code.head index) (fits index) (event index)

theorem uncovered_count [Finite α] [Nonempty α] [Fintype I] (code : PrefixCode α I)
    (fits : ∀ index, code.length index ≤ total) :
    count (fun sample => ¬ ∃ index, HeadMatches (code.head index) (fits index) sample) =
      Nat.card α ^ total - ∑ index, Nat.card α ^ (total - code.length index) := by
  classical
  let covered (sample : Words α total) := ∃ index, HeadMatches (code.head index) (fits index) sample
  have partition := Nat.card_congr (Equiv.sumCompl covered)
  rw [Nat.card_sum, word_space_card] at partition
  change count covered + count (fun sample => ¬covered sample) = Nat.card α ^ total at partition
  have seen : count covered = ∑ index, Nat.card α ^ (total - code.length index) := code_head_count code fits
  change count (fun sample => ¬covered sample) = _
  omega

end Cryptopals.FinitePrefixCodeCount
