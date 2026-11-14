import LZSSMatch

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

/-- Strict improvement retains the incumbent on equal-length matches. -/
def choose (best : Match) : List Match → Match
  | [] => best
  | candidate :: rest =>
      choose (if best.length < candidate.length then candidate else best) rest

theorem choose_origin (best : Match) (candidates : List Match) :
    choose best candidates = best ∨ choose best candidates ∈ candidates := by
  induction candidates generalizing best with
  | nil => simp [choose]
  | cons candidate rest ih =>
      simp only [choose]
      rcases ih (if best.length < candidate.length then candidate else best) with same | later
      · by_cases better : best.length < candidate.length
        · right
          simp_all
        · left
          simpa [better] using same
      · right
        exact List.mem_cons_of_mem candidate later

theorem choose_not_shorter (best : Match) (candidates : List Match) :
    best.length ≤ (choose best candidates).length := by
  induction candidates generalizing best with
  | nil => simp [choose]
  | cons candidate rest ih =>
      simp only [choose]
      by_cases better : best.length < candidate.length
      · simp only [better, ite_true]
        have next := ih candidate
        omega
      · simpa only [better, ite_false] using ih best

theorem choose_dominates (best candidate : Match) (candidates : List Match)
    (present : candidate ∈ candidates) : candidate.length ≤ (choose best candidates).length := by
  induction candidates generalizing best with
  | nil => simp at present
  | cons first rest ih =>
      simp only [choose]
      rcases List.mem_cons.mp present with same | later
      · subst candidate
        by_cases better : best.length < first.length
        · simpa only [better, ite_true] using choose_not_shorter first rest
        · simp only [better, ite_false]
          have next := choose_not_shorter best rest
          omega
      · exact ih (if best.length < first.length then first else best) later

theorem choose_retains_ties (best : Match) (candidates : List Match)
    (bounded : ∀ candidate ∈ candidates, candidate.length ≤ best.length) :
    choose best candidates = best := by
  induction candidates with
  | nil => rfl
  | cons first rest ih =>
      have notBetter : ¬best.length < first.length := by have := bounded first (by simp); omega
      simp only [choose, notBetter, ite_false]
      exact ih (fun candidate member => bounded candidate (by simp [member]))

theorem choose_append (best : Match) (before after : List Match) :
    choose best (before ++ after) = choose (choose best before) after := by
  induction before generalizing best with
  | nil => rfl
  | cons first rest ih =>
      simpa only [List.cons_append, choose] using
        ih (if best.length < first.length then first else best)

theorem choose_strict_ceiling (best : Match) (candidates : List Match) (ceiling : Nat)
    (initial : best.length < ceiling)
    (bounded : ∀ candidate ∈ candidates, candidate.length < ceiling) :
    (choose best candidates).length < ceiling := by
  rcases choose_origin best candidates with same | member
  · simpa only [same] using initial
  · exact bounded _ member

/-- Exact oldest-tie contract: before is strictly smaller, after may tie. -/
theorem choose_first_maximum (best winner : Match) (before after : List Match)
    (initial : best.length < winner.length)
    (earlier : ∀ candidate ∈ before, candidate.length < winner.length)
    (later : ∀ candidate ∈ after, candidate.length ≤ winner.length) :
    choose best (before ++ winner :: after) = winner := by
  rw [choose_append]
  have smaller := choose_strict_ceiling best before winner.length initial earlier
  simp only [choose, smaller, ite_true]
  exact choose_retains_ties winner after later

def candidates (input : List Byte) (index : Nat) : List Nat → List Match
  | [] => []
  | start :: rest => if index - start ≤ 255 then
      matchAt input start index :: candidates input index rest
      else candidates input index rest

/-- The imperative candidate scan written as a tail-recursive state loop. -/
def scanStarts (input : List Byte) (index : Nat) (best : Match) : List Nat → Match
  | [] => best
  | start :: rest =>
      if index - start ≤ 255 then
        let candidate := matchAt input start index
        scanStarts input index (if best.length < candidate.length then candidate else best) rest
      else scanStarts input index best rest

theorem scan_eq_choose (input : List Byte) (index : Nat) (best : Match) (starts : List Nat) :
    scanStarts input index best starts = choose best (candidates input index starts) := by
  induction starts generalizing best with
  | nil => rfl
  | cons start rest ih =>
      by_cases near : index - start ≤ 255
      · simp only [scanStarts, candidates, near, ite_true, choose]
        apply ih
      · simp only [scanStarts, candidates, near, ite_false]
        apply ih

theorem candidate_origin (input : List Byte) (index : Nat) (starts : List Nat) (found : Match) :
    found ∈ candidates input index starts ↔
      ∃ start ∈ starts, index - start ≤ 255 ∧ found = matchAt input start index := by
  induction starts with
  | nil => simp [candidates]
  | cons first rest ih =>
      by_cases near : index - first ≤ 255
      · simp only [candidates, near, ite_true, List.mem_cons, ih]
        constructor
        · rintro (same | ⟨start, member, valid, same⟩)
          · exact ⟨first, by simp, near, same⟩
          · exact ⟨start, by simp [member], valid, same⟩
        · rintro ⟨start, member, valid, same⟩
          rcases member with equal | later
          · subst start
            exact Or.inl same
          · exact Or.inr ⟨start, later, valid, same⟩
      · simp only [candidates, near, ite_false, ih]
        constructor
        · rintro ⟨start, member, valid, same⟩
          exact ⟨start, by simp [member], valid, same⟩
        · rintro ⟨start, member, valid, same⟩
          rcases List.mem_cons.mp member with equal | later
          · subst start
            exact False.elim (near valid)
          · exact ⟨start, later, valid, same⟩

end Cryptopals.LZSS
