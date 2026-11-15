import Std
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! A literal counted bounded first-accepted scan. The observation is a
fixed Boolean function; no successful trace, stopping index or query count
is supplied to the computation. -/
namespace Cryptopals.FiniteFirstAccepted

structure Result where
  answer : Option Nat
  queries : Nat
  deriving DecidableEq

def search (test : Nat → Bool) (start : Nat) : Nat → Result
  | 0 => ⟨none, 0⟩
  | remaining + 1 =>
      if test start then ⟨some start, 1⟩
      else
        let tail := search test (start + 1) remaining
        ⟨tail.answer, tail.queries + 1⟩

theorem queries_le (test : Nat → Bool) (start fuel : Nat) :
    (search test start fuel).queries ≤ fuel := by
  induction fuel generalizing start with
  | zero => simp [search]
  | succ fuel ih =>
      cases observed : test start with
      | false => simpa [search, observed] using Nat.succ_le_succ (ih (start + 1))
      | true => simp [search, observed]

theorem answer_sound (test : Nat → Bool) (start fuel found : Nat)
    (answer : (search test start fuel).answer = some found) :
    start ≤ found ∧ found < start + fuel ∧ test found = true := by
  induction fuel generalizing start with
  | zero => simp [search] at answer
  | succ fuel ih =>
      cases observed : test start with
      | false =>
          have tail : (search test (start + 1) fuel).answer = some found := by
            simpa [search, observed] using answer
          obtain ⟨lower, upper, accepted⟩ := ih (start + 1) tail
          exact ⟨by omega, by omega, accepted⟩
      | true =>
          have equal : start = found := by simpa [search, observed] using answer
          subst found
          exact ⟨Nat.le_refl _, by omega, observed⟩

theorem answer_none_iff (test : Nat → Bool) (start fuel : Nat) :
    (search test start fuel).answer = none ↔
      ∀ index, start ≤ index → index < start + fuel → test index = false := by
  induction fuel generalizing start with
  | zero =>
      constructor
      · intro _ index lower upper; omega
      · intro _; rfl
  | succ fuel ih =>
      cases observed : test start with
      | false =>
          have tail : (search test start (fuel + 1)).answer =
              (search test (start + 1) fuel).answer := by simp [search, observed]
          rw [tail, ih]
          constructor
          · intro rejected index lower upper
            by_cases first : index = start
            · subst index; exact observed
            · exact rejected index (by omega) (by omega)
          · intro rejected index lower upper
            exact rejected index (by omega) (by omega)
      | true =>
          constructor
          · intro exhausted; simp [search, observed] at exhausted
          · intro rejected
            have impossible := rejected start (Nat.le_refl _) (by omega)
            simp [observed] at impossible

theorem none_query_count (test : Nat → Bool) (start fuel : Nat)
    (exhausted : (search test start fuel).answer = none) :
    (search test start fuel).queries = fuel := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
      cases observed : test start with
      | false =>
          have tail : (search test (start + 1) fuel).answer = none := by
            simpa [search, observed] using exhausted
          simp [search, observed, ih (start + 1) tail]
      | true => simp [search, observed] at exhausted

theorem some_query_count (test : Nat → Bool) (start fuel found : Nat)
    (answer : (search test start fuel).answer = some found) :
    (search test start fuel).queries = found - start + 1 := by
  induction fuel generalizing start with
  | zero => simp [search] at answer
  | succ fuel ih =>
      cases observed : test start with
      | false =>
          have tail : (search test (start + 1) fuel).answer = some found := by
            simpa [search, observed] using answer
          have count := ih (start + 1) tail
          have lower := (answer_sound test (start + 1) fuel found tail).1
          have current : (search test start (fuel + 1)).queries =
              (search test (start + 1) fuel).queries + 1 := by simp [search, observed]
          rw [current, count]
          omega
      | true =>
          have equal : start = found := by simpa [search, observed] using answer
          subst found
          simp [search, observed]

theorem preceding_rejected (test : Nat → Bool) (start fuel found : Nat)
    (answer : (search test start fuel).answer = some found)
    (index : Nat) (lower : start ≤ index) (before : index < found) :
    test index = false := by
  induction fuel generalizing start with
  | zero => simp [search] at answer
  | succ fuel ih =>
      cases observed : test start with
      | false =>
          have tail : (search test (start + 1) fuel).answer = some found := by
            simpa [search, observed] using answer
          by_cases first : index = start
          · subst index; exact observed
          · exact ih (start + 1) tail (by omega)
      | true =>
          have equal : start = found := by simpa [search, observed] using answer
          omega

theorem finds_of_witness (test : Nat → Bool) (start fuel witness : Nat)
    (lower : start ≤ witness) (upper : witness < start + fuel)
    (accepted : test witness = true) :
    ∃ found, (search test start fuel).answer = some found := by
  cases result : (search test start fuel).answer with
  | none =>
      have rejected := (answer_none_iff test start fuel).mp result witness lower upper
      simp [accepted] at rejected
  | some found => exact ⟨found, rfl⟩

theorem first_accepted_le (test : Nat → Bool) (start fuel found witness : Nat)
    (answer : (search test start fuel).answer = some found)
    (lower : start ≤ witness) (accepted : test witness = true) : found ≤ witness := by
  by_cases ordered : found ≤ witness
  · exact ordered
  · have rejected := preceding_rejected test start fuel found answer witness lower (by omega)
    simp [accepted] at rejected

theorem no_exhaustion_of_witness (test : Nat → Bool) (start fuel witness : Nat)
    (lower : start ≤ witness) (upper : witness < start + fuel)
    (accepted : test witness = true) : (search test start fuel).answer ≠ none := by
  obtain ⟨found, result⟩ := finds_of_witness test start fuel witness lower upper accepted
  rw [result]
  exact Option.some_ne_none found

end Cryptopals.FiniteFirstAccepted
