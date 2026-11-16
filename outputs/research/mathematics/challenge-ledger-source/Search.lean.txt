import Std
import Init.Data.Rat.Lemmas

/-! Exact rational scoring and a stable maximum search. No language oracle is assumed. -/
namespace Cryptopals.Search

def bestBy (score : A → Rat) (incumbent : A) : List A → A
  | [] => incumbent
  | candidate :: rest =>
      bestBy score (if score incumbent < score candidate then candidate else incumbent) rest

theorem best_ge_initial (score : A → Rat) (xs : List A) (initial : A) :
    score initial ≤ score (bestBy score initial xs) := by
  induction xs generalizing initial with
  | nil => exact Rat.le_refl
  | cons candidate rest ih =>
      by_cases h : score initial < score candidate
      · simp only [bestBy, ite_eq_left h]
        exact Rat.le_trans (Rat.le_of_lt h) (ih candidate)
      · simp only [bestBy, ite_eq_right h]
        exact ih initial

theorem best_ge_member (score : A → Rat) (xs : List A) (initial value : A)
    (member : value ∈ xs) : score value ≤ score (bestBy score initial xs) := by
  induction xs generalizing initial with
  | nil => simp at member
  | cons candidate rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst value
        by_cases h : score initial < score candidate
        · simp only [bestBy, ite_eq_left h]
          exact best_ge_initial score rest candidate
        · simp only [bestBy, ite_eq_right h]
          exact Rat.le_trans (Rat.not_lt.mp h) (best_ge_initial score rest initial)
      · simp only [bestBy]
        exact ih _ later

theorem best_is_candidate (score : A → Rat) (xs : List A) (initial : A) :
    bestBy score initial xs = initial ∨ bestBy score initial xs ∈ xs := by
  induction xs generalizing initial with
  | nil => exact Or.inl rfl
  | cons candidate rest ih =>
      by_cases h : score initial < score candidate
      · simp only [bestBy, ite_eq_left h]
        rcases ih candidate with same | member
        · exact Or.inr (List.mem_cons.mpr (Or.inl same))
        · exact Or.inr (List.mem_cons.mpr (Or.inr member))
      · simp only [bestBy, ite_eq_right h]
        rcases ih initial with same | member
        · exact Or.inl same
        · exact Or.inr (List.mem_cons.mpr (Or.inr member))

theorem best_recovers_unique (score : A → Rat) (xs : List A) (initial winner : A)
    (member : winner ∈ xs)
    (unique : ∀ value, value ≠ winner → score value < score winner) :
    bestBy score initial xs = winner := by
  classical
  by_cases same : bestBy score initial xs = winner
  · exact same
  · exfalso
    exact (Rat.not_lt.mpr (best_ge_member score xs initial winner member))
      (unique _ same)


end Cryptopals.Search
