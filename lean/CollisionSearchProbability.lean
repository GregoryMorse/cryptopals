import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Piecewise
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Algebra.Order.Ring.Pow
import Mathlib.Data.Fintype.Card
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Nat.Size
import Mathlib.Data.Rat.Cast.Order

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionSearchProbability

/-- Number of uniformly weighted paths that continue to fail. The continuation
predicate can depend on the full history, so a fixed independent success set
is not assumed. Each fresh branch must really have the stated uniform law. -/
def failureCount (population : Nat)
    (continues : List (Fin population) → Fin population → Bool) :
    Nat → List (Fin population) → Nat
  | 0, _ => 1
  | trials + 1, history =>
      ∑ choice : Fin population,
        if continues history choice then
          failureCount population continues trials (history ++ [choice]) else 0

theorem uniform_path_count (population trials : Nat) :
    Fintype.card (Fin trials → Fin population) = population ^ trials := by simp

theorem adaptive_failure_count_bound (population badChoices : Nat)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ badChoices) :
    ∀ trials history, failureCount population continues trials history ≤ badChoices ^ trials := by
  intro trials
  induction trials with
  | zero => intro history; simp [failureCount]
  | succ trials ih =>
      intro history
      change (∑ choice : Fin population,
        if continues history choice then
          failureCount population continues trials (history ++ [choice]) else 0) ≤ _
      calc
        _ ≤ ∑ choice : Fin population,
            if continues history choice then badChoices ^ trials else 0 := by
          apply Finset.sum_le_sum
          intro choice _
          split
          · exact ih _
          · exact Nat.le_refl 0
        _ = ((Finset.univ : Finset (Fin population)).filter
            (fun choice => continues history choice = true)).card * badChoices ^ trials := by
          simp [Finset.sum_ite]
        _ ≤ badChoices * badChoices ^ trials := Nat.mul_le_mul_right _ (hazard history)
        _ = badChoices ^ (trials + 1) := by rw [Nat.pow_succ, Nat.mul_comm]

/-- A history with no successful branch really can exhaust with probability
one. Finite scan length alone gives no small failure guarantee. -/
theorem no_success_exhausts (population trials : Nat) (history : List (Fin population)) :
    failureCount population (fun _ _ => true) trials history = population ^ trials := by
  induction trials generalizing history with
  | zero => rfl
  | succ trials ih => simp [failureCount, ih, Nat.pow_succ, Nat.mul_comm]

/-- A complete population-sized block of fresh trials halves the worst-case
failure weight when at least one of the population choices succeeds. -/
theorem population_block_halves (population : Nat) (positive : 0 < population) :
    2 * (population - 1) ^ population ≤ population ^ population := by
  have bernoulli :
      (population - 1) ^ population + population * (population - 1) ^ (population - 1) ≤
        population ^ population := by
    simpa [Nat.sub_add_cancel (show 1 ≤ population by omega)] using
      (pow_add_mul_le_add_pow (a := population - 1) (b := 1)
        (Nat.zero_le _) (by omega) population)
  have power : (population - 1) ^ population ≤
      population * (population - 1) ^ (population - 1) := by
    calc
      _ = (population - 1) ^ (population - 1 + 1) := by
        rw [Nat.sub_add_cancel (show 1 ≤ population by omega)]
      _ = (population - 1) * (population - 1) ^ (population - 1) := by rw [Nat.pow_succ']
      _ ≤ population * (population - 1) ^ (population - 1) :=
        Nat.mul_le_mul_right _ (by omega)
  omega

theorem amplified_union_budget (population events bits spare : Nat) (positive : 0 < population)
    (allocated : events ≤ 2 ^ spare) :
    events * (population - 1) ^ (population * (bits + spare)) * 2 ^ bits ≤
      population ^ (population * (bits + spare)) := by
  have repeated := Nat.pow_le_pow_left (population_block_halves population positive) (bits + spare)
  have repeated' : 2 ^ (bits + spare) * (population - 1) ^ (population * (bits + spare)) ≤
      population ^ (population * (bits + spare)) := by
    simpa [Nat.mul_pow, Nat.pow_mul] using repeated
  have allocation : events * 2 ^ bits ≤ 2 ^ (bits + spare) := by
    rw [Nat.pow_add]
    simpa [Nat.mul_comm] using Nat.mul_le_mul_right (2 ^ bits) allocated
  calc
    _ = (events * 2 ^ bits) * (population - 1) ^ (population * (bits + spare)) := by ac_rfl
    _ ≤ 2 ^ (bits + spare) * (population - 1) ^ (population * (bits + spare)) :=
      Nat.mul_le_mul_right _ allocation
    _ ≤ _ := repeated'

/-- Total exhaustion allocation over adaptive stages under the per-history
uniform-branch hazard. This is a count bound on the displayed finite uniform
sample space; it does not establish that a deterministic AES counter has it. -/
theorem adaptive_union_failure_budget (population events bits spare : Nat)
    (positive : 0 < population) (allocated : events ≤ 2 ^ spare)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ population - 1) :
    events * failureCount population continues (population * (bits + spare)) [] * 2 ^ bits ≤
      population ^ (population * (bits + spare)) := by
  have count := adaptive_failure_count_bound population (population - 1) continues hazard
    (population * (bits + spare)) []
  have scaled := Nat.mul_le_mul_right (2 ^ bits) (Nat.mul_le_mul_left events count)
  exact scaled.trans (amplified_union_budget population events bits spare positive allocated)

/-- A constant-free sufficient number of trials for a 128-bit union budget.
The caller supplies the actual hazard and uniform-choice interpretation. -/
theorem engineering_128_trial_budget (population events : Nat) (positive : 0 < population)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ population - 1) :
    events * failureCount population continues (population * (128 + events.size)) [] * 2 ^ 128 ≤
      population ^ (population * (128 + events.size)) :=
  adaptive_union_failure_budget population events 128 events.size positive
    (Nat.lt_size_self events).le continues hazard

/-- The exact rational probability bound in the displayed finite uniform tree.
No claim is made that counter-generated AES observations satisfy this law. -/
theorem engineering_128_probability (population events : Nat) (positive : 0 < population)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ population - 1) :
    ((events * failureCount population continues (population * (128 + events.size)) [] : Nat) : Rat) /
        ((population ^ (population * (128 + events.size)) : Nat) : Rat) ≤
      (1 : Rat) / ((2 ^ 128 : Nat) : Rat) := by
  have denominator : (0 : Rat) < ((population ^ (population * (128 + events.size)) : Nat) : Rat) := by
    exact_mod_cast Nat.pow_pos positive
  have security : (0 : Rat) < ((2 ^ 128 : Nat) : Rat) := by
    exact_mod_cast (Nat.pow_pos (by decide : 0 < 2) : (0 : Nat) < 2 ^ 128)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast engineering_128_trial_budget population events positive continues hazard

end Cryptopals.CollisionSearchProbability
