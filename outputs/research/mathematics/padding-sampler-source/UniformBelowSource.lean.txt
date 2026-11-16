import Std

set_option autoImplicit false

namespace Cryptopals.UniformBelowSource

structure Sample where
  answer : Option Nat
  used : Nat
deriving DecidableEq, Repr

/-- Manual first-acceptance rejection sampling from a finite source prefix. -/
def sample (bound : Nat) : List Nat → Sample
  | [] => ⟨none, 0⟩
  | word :: rest =>
      if word < bound then ⟨some word, 1⟩
      else
        let later := sample bound rest
        ⟨later.answer, later.used + 1⟩

theorem used_le (bound : Nat) (words : List Nat) :
    (sample bound words).used ≤ words.length := by
  induction words with
  | nil => exact Nat.le_refl _
  | cons word rest ih =>
    rw [sample]
    split
    · change 1 ≤ rest.length + 1
      omega
    · change (sample bound rest).used + 1 ≤ rest.length + 1
      omega

theorem answer_in_range (bound : Nat) (words : List Nat) (value : Nat)
    (found : (sample bound words).answer = some value) : value < bound := by
  induction words with
  | nil => cases found
  | cons word rest ih =>
    by_cases accepted : word < bound
    · rw [sample, ite_eq_left accepted] at found
      exact Option.some.inj found ▸ accepted
    · rw [sample, ite_eq_right accepted] at found
      exact ih found

theorem answer_is_source_word (bound : Nat) (words : List Nat) (value : Nat)
    (found : (sample bound words).answer = some value) : value ∈ words := by
  induction words with
  | nil => cases found
  | cons word rest ih =>
    by_cases accepted : word < bound
    · rw [sample, ite_eq_left accepted] at found
      have same := Option.some.inj found
      subst value
      exact List.mem_cons_self
    · rw [sample, ite_eq_right accepted] at found
      exact List.mem_cons_of_mem _ (ih found)

theorem found_consumes (bound : Nat) (words : List Nat) (value : Nat)
    (found : (sample bound words).answer = some value) : 0 < (sample bound words).used := by
  cases words with
  | nil => cases found
  | cons word rest =>
    rw [sample]
    split <;> change 0 < _ + 1 <;> omega

theorem none_iff_all_rejected (bound : Nat) (words : List Nat) :
    (sample bound words).answer = none ↔ ∀ word ∈ words, bound ≤ word := by
  induction words with
  | nil => simp [sample]
  | cons word rest ih =>
    by_cases accepted : word < bound
    · rw [sample, ite_eq_left accepted]
      constructor
      · intro impossible; cases impossible
      · intro rejected
        have current := rejected word (List.mem_cons_self)
        omega
    · rw [sample, ite_eq_right accepted, ih]
      constructor
      · intro rejected value member
        rcases List.mem_cons.mp member with same | tail
        · subst value; omega
        · exact rejected value tail
      · intro rejected value member
        exact rejected value (List.mem_cons_of_mem _ member)

theorem none_uses_all (bound : Nat) (words : List Nat)
    (absent : (sample bound words).answer = none) : (sample bound words).used = words.length := by
  induction words with
  | nil => rfl
  | cons word rest ih =>
    have rejected := (none_iff_all_rejected bound (word :: rest)).mp absent word (by simp)
    rw [sample, ite_eq_right (by omega : ¬word < bound)] at absent ⊢
    change (sample bound rest).used + 1 = rest.length + 1
    exact congrArg (· + 1) (ih absent)

theorem accepted_prefix (bound word : Nat) (rest : List Nat) (accepted : word < bound) :
    sample bound (word :: rest) = ⟨some word, 1⟩ := by
  rw [sample, ite_eq_left accepted]

theorem rejected_prefix (bound word : Nat) (rest : List Nat) (rejected : bound ≤ word) :
    sample bound (word :: rest) = ⟨(sample bound rest).answer, (sample bound rest).used + 1⟩ := by
  rw [sample, ite_eq_right (by omega : ¬word < bound)]

/-- An explicit attempt cap; unused source words never enter the sampler. -/
def capped (bound attempts : Nat) (words : List Nat) : Sample := sample bound (words.take attempts)

theorem capped_words_le (bound attempts : Nat) (words : List Nat) :
    (capped bound attempts words).used ≤ attempts := by
  have count := used_le bound (words.take attempts)
  simp only [List.length_take] at count
  exact Nat.le_trans count (Nat.min_le_left _ _)

theorem capped_none_uses_all_attempts (bound attempts : Nat) (words : List Nat)
    (available : attempts ≤ words.length) (absent : (capped bound attempts words).answer = none) :
    (capped bound attempts words).used = attempts := by
  have count := none_uses_all bound (words.take attempts) absent
  simpa only [capped, List.length_take, Nat.min_eq_left available] using count

end Cryptopals.UniformBelowSource
