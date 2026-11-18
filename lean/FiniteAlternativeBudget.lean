import Mathlib.Data.Finset.Card

set_option autoImplicit false
set_option Elab.async false

/-! Exact work and event counts for two finite attempts on a shared input.
The alternative may use the first report. The probability bound uses the
failure count on reached alternative inputs. -/
namespace Cryptopals.FiniteAlternativeBudget

inductive Outcome (α : Type*) where
  | value (result : α)
  | rejected
  | exhausted

variable {Ω α : Type*}

def Outcome.retry : Outcome α → Bool
  | .value _ => false
  | .rejected | .exhausted => true

def Outcome.Correct (valid : α → Prop) : Outcome α → Prop
  | .value item => valid item
  | .rejected | .exhausted => False

def Outcome.Wrong (valid : α → Prop) : Outcome α → Prop
  | .value item => ¬ valid item
  | .rejected | .exhausted => False

structure Report (α : Type*) where
  outcome : Outcome α
  work : Nat

def compose (first : Report α) (alternative : Unit → Report α) : Report α :=
  if first.outcome.retry then
    let second := alternative ()
    ⟨second.outcome, first.work + second.work⟩
  else first

structure Attempts (Ω α : Type*) where
  first : Ω → Report α
  alternative : Ω → Report α → Report α

def Attempts.reached (attempts : Attempts Ω α) (state : Ω) : Prop :=
  (attempts.first state).outcome.retry = true

def Attempts.second (attempts : Attempts Ω α) (state : Ω) : Report α :=
  attempts.alternative state (attempts.first state)

def Attempts.run (attempts : Attempts Ω α) (state : Ω) : Report α :=
  let first := attempts.first state
  compose first (fun () => attempts.alternative state first)

open scoped Classical in
theorem work_exact (attempts : Attempts Ω α) (state : Ω) :
    (attempts.run state).work = (attempts.first state).work +
      if attempts.reached state then (attempts.second state).work else 0 := by
  by_cases reached : (attempts.first state).outcome.retry = true <;>
    simp [Attempts.run, compose, reached, Attempts.reached, Attempts.second]

theorem work_le (attempts : Attempts Ω α) (state : Ω) (firstCap secondCap : Nat)
    (firstBound : (attempts.first state).work ≤ firstCap)
    (secondBound : attempts.reached state → (attempts.second state).work ≤ secondCap) :
    (attempts.run state).work ≤ firstCap + secondCap := by
  rw [work_exact]
  by_cases reached : attempts.reached state
  · rw [ite_eq_left reached]
    exact Nat.add_le_add firstBound (secondBound reached)
  · rw [ite_eq_right reached]
    exact Nat.add_le_add firstBound (Nat.zero_le _)

theorem terminal_event (attempts : Attempts Ω α) (state : Ω) (event : Outcome α → Prop) :
    event (attempts.run state).outcome ↔
      (¬ attempts.reached state ∧ event (attempts.first state).outcome) ∨
      (attempts.reached state ∧ event (attempts.second state).outcome) := by
  by_cases reached : (attempts.first state).outcome.retry = true <;>
    simp [Attempts.run, compose, reached, Attempts.reached, Attempts.second]

theorem complete_of_attempts (attempts : Attempts Ω α) (valid : Ω → α → Prop) (state : Ω)
    (firstSound : ¬ attempts.reached state → (attempts.first state).outcome.Correct (valid state))
    (alternativeComplete : attempts.reached state → (attempts.second state).outcome.Correct (valid state)) :
    (attempts.run state).outcome.Correct (valid state) := by
  apply (terminal_event attempts state (Outcome.Correct (valid state))).mpr
  by_cases reached : attempts.reached state
  · exact Or.inr ⟨reached, alternativeComplete reached⟩
  · exact Or.inl ⟨reached, firstSound reached⟩

open scoped Classical in
noncomputable def eventCount (population : Finset Ω) (event : Ω → Prop) : Nat :=
  (population.filter event).card

private theorem count_congr (population : Finset Ω) {first second : Ω → Prop}
    (equivalent : ∀ state, first state ↔ second state) :
    eventCount population first = eventCount population second := by
  rw [show first = second from funext fun state => propext (equivalent state)]

private theorem count_partition (population : Finset Ω) (event branch : Ω → Prop) :
    eventCount population event = eventCount population (fun state => ¬ branch state ∧ event state) +
      eventCount population (fun state => branch state ∧ event state) := by
  classical
  simpa only [eventCount, Finset.filter_filter, and_comm, not_not] using
    (Finset.card_filter_add_card_filter_not (s := population.filter event) (fun state => ¬ branch state)).symm

theorem terminal_event_count (attempts : Attempts Ω α) (population : Finset Ω) (event : Ω → Outcome α → Prop) :
    eventCount population (fun state => event state (attempts.run state).outcome) =
      eventCount population (fun state => ¬ attempts.reached state ∧ event state (attempts.first state).outcome) +
      eventCount population (fun state => attempts.reached state ∧ event state (attempts.second state).outcome) := by
  rw [count_partition population _ attempts.reached]
  congr 1
  · apply count_congr population
    intro state
    rw [terminal_event attempts state (event state)]
    by_cases reached : attempts.reached state <;> simp [reached]
  · apply count_congr population
    intro state
    rw [terminal_event attempts state (event state)]
    by_cases reached : attempts.reached state <;> simp [reached]

def Attempts.failure (attempts : Attempts Ω α) (valid : Ω → α → Prop) (state : Ω) : Prop :=
  ¬ (attempts.run state).outcome.Correct (valid state)

def Attempts.firstWrong (attempts : Attempts Ω α) (valid : Ω → α → Prop) (state : Ω) : Prop :=
  (attempts.first state).outcome.Wrong (valid state)

def Attempts.alternativeFailure (attempts : Attempts Ω α) (valid : Ω → α → Prop) (state : Ω) : Prop :=
  attempts.reached state ∧ ¬ (attempts.second state).outcome.Correct (valid state)

theorem failure_count (attempts : Attempts Ω α) (population : Finset Ω) (valid : Ω → α → Prop) :
    eventCount population (attempts.failure valid) = eventCount population (attempts.firstWrong valid) +
      eventCount population (attempts.alternativeFailure valid) := by
  unfold Attempts.failure
  rw [terminal_event_count attempts population (fun state outcome => ¬ outcome.Correct (valid state))]
  congr 1
  apply count_congr population
  intro state
  cases first : (attempts.first state).outcome <;>
    simp [Attempts.firstWrong, Attempts.reached, first, Outcome.retry, Outcome.Wrong, Outcome.Correct]

theorem alternative_bound (attempts : Attempts Ω α) (population : Finset Ω) (valid : Ω → α → Prop)
    (reachBits conditionalBits : Nat)
    (reachBound : eventCount population attempts.reached * 2 ^ reachBits ≤ population.card)
    (conditionalBound : eventCount population (attempts.alternativeFailure valid) * 2 ^ conditionalBits ≤
      eventCount population attempts.reached) :
    eventCount population (attempts.alternativeFailure valid) * 2 ^ (reachBits + conditionalBits) ≤ population.card := by
  calc
    _ = (eventCount population (attempts.alternativeFailure valid) * 2 ^ conditionalBits) * 2 ^ reachBits := by
      rw [Nat.pow_add, Nat.mul_assoc, Nat.mul_comm (2 ^ reachBits) (2 ^ conditionalBits)]
    _ ≤ eventCount population attempts.reached * 2 ^ reachBits := Nat.mul_le_mul_right _ conditionalBound
    _ ≤ population.card := reachBound

theorem failure_bound (attempts : Attempts Ω α) (population : Finset Ω) (valid : Ω → α → Prop)
    (bits reachBits conditionalBits : Nat) (allocation : bits + 1 ≤ reachBits + conditionalBits)
    (firstBound : eventCount population (attempts.firstWrong valid) * 2 ^ (bits + 1) ≤ population.card)
    (reachBound : eventCount population attempts.reached * 2 ^ reachBits ≤ population.card)
    (conditionalBound : eventCount population (attempts.alternativeFailure valid) * 2 ^ conditionalBits ≤
      eventCount population attempts.reached) :
    eventCount population (attempts.failure valid) * 2 ^ bits ≤ population.card := by
  have alt : eventCount population (attempts.alternativeFailure valid) * 2 ^ (bits + 1) ≤ population.card :=
    (Nat.mul_le_mul_left _ (Nat.pow_le_pow_right (by decide) allocation)).trans
      (alternative_bound attempts population valid reachBits conditionalBits reachBound conditionalBound)
  have twice : eventCount population (attempts.failure valid) * 2 ^ (bits + 1) ≤ population.card + population.card := by
    rw [failure_count, Nat.add_mul]
    exact Nat.add_le_add firstBound alt
  rw [Nat.pow_succ, ← Nat.mul_assoc, Nat.mul_two] at twice
  omega

theorem failure_bound_128 (attempts : Attempts Ω α) (population : Finset Ω) (valid : Ω → α → Prop)
    (reachBits conditionalBits : Nat) (allocation : 129 ≤ reachBits + conditionalBits)
    (firstBound : eventCount population (attempts.firstWrong valid) * 2 ^ 129 ≤ population.card)
    (reachBound : eventCount population attempts.reached * 2 ^ reachBits ≤ population.card)
    (conditionalBound : eventCount population (attempts.alternativeFailure valid) * 2 ^ conditionalBits ≤
      eventCount population attempts.reached) :
    eventCount population (attempts.failure valid) * 2 ^ 128 ≤ population.card :=
  failure_bound attempts population valid 128 reachBits conditionalBits allocation firstBound reachBound conditionalBound

end Cryptopals.FiniteAlternativeBudget
