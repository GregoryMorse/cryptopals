import CompressionMinima
import Mathlib.Data.List.Sort

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionScore

/-- Forward form of the manual backward insertion: equal values remain
before the newly inserted value. -/
def insertOrdered (value : Nat) : List Nat → List Nat
  | [] => [value]
  | first :: rest => if first ≤ value then first :: insertOrdered value rest
      else value :: first :: rest

theorem insert_perm_cons (value : Nat) (values : List Nat) :
    (insertOrdered value values).Perm (value :: values) := by
  induction values with
  | nil => rfl
  | cons first rest ih =>
      by_cases earlier : first ≤ value
      · simp only [insertOrdered, earlier, ite_true]
        exact (List.Perm.cons first ih).trans (List.Perm.swap value first rest)
      · simp only [insertOrdered, earlier, ite_false]
        rfl

theorem insert_perm (value : Nat) (values : List Nat) :
    (insertOrdered value values).Perm (values ++ [value]) :=
  (insert_perm_cons value values).trans (List.perm_append_comm (l₁ := [value]) (l₂ := values))

theorem insert_sorted (value : Nat) (values : List Nat) (sorted : values.Pairwise (· ≤ ·)) :
    (insertOrdered value values).Pairwise (· ≤ ·) := by
  induction values with
  | nil => simp [insertOrdered]
  | cons first rest ih =>
      obtain ⟨lower, tail⟩ := List.pairwise_cons.mp sorted
      by_cases earlier : first ≤ value
      · simp only [insertOrdered, earlier, ite_true]
        apply List.pairwise_cons.mpr
        constructor
        · intro item present
          have original := (insert_perm_cons value rest).mem_iff.mp present
          rcases List.mem_cons.mp original with same | later
          · simpa only [same] using earlier
          · exact lower item later
        · exact ih tail
      · simp only [insertOrdered, earlier, ite_false]
        apply List.pairwise_cons.mpr
        constructor
        · intro item present
          rcases List.mem_cons.mp present with same | later
          · subst item
            omega
          · have bound := lower item later
            omega
        · exact sorted

def manualSort (values : List Nat) : List Nat := values.foldl (fun ordered value => insertOrdered value ordered) []

theorem sort_acc (values ordered : List Nat) (sorted : ordered.Pairwise (· ≤ ·)) :
    (values.foldl (fun ordered value => insertOrdered value ordered) ordered).Pairwise (· ≤ ·) ∧
      (values.foldl (fun ordered value => insertOrdered value ordered) ordered).Perm (ordered ++ values) := by
  induction values generalizing ordered with
  | nil => simpa using And.intro sorted (List.Perm.refl ordered)
  | cons first rest ih =>
      have next := ih (insertOrdered first ordered) (insert_sorted first ordered sorted)
      refine ⟨next.1, ?_⟩
      have perm := next.2.trans ((insert_perm first ordered).append_right rest)
      simpa only [List.append_assoc, List.singleton_append, List.foldl_cons] using perm

theorem manual_sort_perm (values : List Nat) : (manualSort values).Perm values := by
  simpa only [manualSort, List.nil_append] using (sort_acc values [] (by simp)).2

theorem manual_sort_sorted (values : List Nat) : (manualSort values).Pairwise (· ≤ ·) :=
  (sort_acc values [] (by simp)).1

theorem manual_sort_routes_agree (values : List Nat) :
    manualSort values = values.mergeSort (· ≤ ·) := by
  apply List.Perm.eq_of_pairwise' (manual_sort_sorted values) (List.pairwise_mergeSort' (· ≤ ·) values)
  exact (manual_sort_perm values).trans (List.mergeSort_perm values (· ≤ ·)).symm

structure Summary where
  total : Nat
  maximum : Nat
  ordered : List Nat

def summaryStep (state : Summary) (value : Nat) : Summary :=
  ⟨state.total + value, max state.maximum value, insertOrdered value state.ordered⟩

def summary (values : List Nat) : Summary := values.foldl summaryStep ⟨0, 0, []⟩

theorem maximum_step_eq (state value : Nat) :
    (if state < value then value else state) = max state value := by
  by_cases greater : state < value
  · simp [greater, max_eq_right (by omega : state ≤ value)]
  · simp [greater, max_eq_left (by omega : value ≤ state)]

theorem summary_fields (values : List Nat) :
    (summary values).total = values.sum ∧
      (summary values).maximum = values.foldl max 0 ∧ (summary values).ordered = manualSort values := by
  induction values using List.reverseRecOn with
  | nil => simp [summary, manualSort]
  | append_singleton values value ih =>
      have next : summary (values ++ [value]) = summaryStep (summary values) value := by
        simp [summary, List.foldl_append]
      rw [next]
      obtain ⟨total, maximum, ordered⟩ := ih
      simp only [summaryStep, total, maximum, ordered, List.sum_append, List.sum_singleton,
        List.foldl_append, List.foldl_cons, List.foldl_nil, manualSort]
      exact ⟨trivial, trivial, trivial⟩

def referenceScore (lengths : List Nat) : List Nat :=
  lengths.sum :: lengths.foldl max 0 :: lengths.mergeSort (· ≤ ·)

def manualScore (lengths : List Nat) : List Nat :=
  let result := summary lengths
  result.total :: result.maximum :: result.ordered

theorem score_routes_agree (lengths : List Nat) : manualScore lengths = referenceScore lengths := by
  obtain ⟨total, maximum, ordered⟩ := summary_fields lengths
  simp only [manualScore, referenceScore, total, maximum, ordered, manual_sort_routes_agree]

theorem score_width (lengths : List Nat) (count : lengths.length = 65) :
    (manualScore lengths).length = 67 := by
  rw [score_routes_agree]
  simp [referenceScore, count]

def profile {β : Type} (alignments : List β) (length : β → Nat) : List Nat := alignments.map length

theorem full_alignment_profile {β : Type} (alignments : List β) (length : β → Nat)
    (count : alignments.length = 65) :
    (profile alignments length).length = 65 ∧
      manualScore (profile alignments length) = referenceScore (profile alignments length) ∧
      (manualScore (profile alignments length)).length = 67 := by
  have rows : (profile alignments length).length = 65 := by simp [profile, count]
  exact ⟨rows, score_routes_agree _, score_width _ rows⟩

end Cryptopals.CompressionScore
