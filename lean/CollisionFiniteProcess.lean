import CollisionRetryProbability

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionFiniteProcess

variable {State : Type} (Choice : State → Type) [∀ state, Fintype (Choice state)]

/-- Exact conditional-uniform finite kernel. Choices and their counts may
depend on the current state; independence between failure events is not a
premise. Concrete compression outputs must separately satisfy this law. -/
def failureProbability (step : ∀ state, Choice state → Option State) : Nat → State → Rat
  | 0, _ => 0
  | count + 1, state =>
      (∑ choice : Choice state,
        match step state choice with
        | none => 1
        | some next => failureProbability step count next) / (Fintype.card (Choice state) : Rat)

def badChoices (step : ∀ state, Choice state → Option State) (state : State) : Finset (Choice state) :=
  Finset.univ.filter (fun choice => (step state choice).isNone)

theorem failure_bound (step : ∀ state, Choice state → Option State) (valid : State → Prop)
    (closed : ∀ state, valid state → ∀ choice next, step state choice = some next → valid next)
    (positive : ∀ state, valid state → 0 < Fintype.card (Choice state))
    (epsilon : Rat) (nonnegative : 0 ≤ epsilon)
    (hazard : ∀ state, valid state →
      ((badChoices Choice step state).card : Rat) / (Fintype.card (Choice state) : Rat) ≤ epsilon) :
    ∀ count state, valid state → failureProbability Choice step count state ≤ (count : Rat) * epsilon := by
  intro count
  induction count with
  | zero => intro state _; simp [failureProbability]
  | succ count ih =>
      intro state admitted
      have countNonnegative : (0 : Rat) ≤ (count : Rat) := by exact_mod_cast Nat.zero_le count
      have tailNonnegative := mul_nonneg countNonnegative nonnegative
      have pointwise : ∀ choice : Choice state,
          (match step state choice with | none => 1 | some next => failureProbability Choice step count next) ≤
            (if (step state choice).isNone then (1 : Rat) else 0) + (count : Rat) * epsilon := by
        intro choice
        cases next : step state choice with
        | none => simpa only [Option.isNone_none, Bool.true_eq, ite_true] using le_add_of_nonneg_right tailNonnegative
        | some following =>
            simpa only [Option.isNone_some, Bool.false_eq_true, ite_false, zero_add] using
              ih following (closed state admitted choice following next)
      have sumBound := Finset.sum_le_sum (s := Finset.univ) (fun choice _ => pointwise choice)
      have exactSum : (∑ choice : Choice state,
          ((if (step state choice).isNone then (1 : Rat) else 0) + (count : Rat) * epsilon)) =
          ((badChoices Choice step state).card : Rat) + (Fintype.card (Choice state) : Rat) * ((count : Rat) * epsilon) := by
        simp [badChoices, Finset.sum_add_distrib, Finset.sum_ite]
      rw [exactSum] at sumBound
      have denominator : (0 : Rat) < (Fintype.card (Choice state) : Rat) := by exact_mod_cast positive state admitted
      calc
        _ ≤ (((badChoices Choice step state).card : Rat) +
              (Fintype.card (Choice state) : Rat) * ((count : Rat) * epsilon)) / (Fintype.card (Choice state) : Rat) :=
          div_le_div_of_nonneg_right sumBound (le_of_lt denominator)
        _ = ((badChoices Choice step state).card : Rat) / (Fintype.card (Choice state) : Rat) + (count : Rat) * epsilon := by
          rw [add_div, mul_div_cancel_left₀ _ (ne_of_gt denominator)]
        _ ≤ epsilon + (count : Rat) * epsilon := add_le_add (hazard state admitted) (le_refl ((count : Rat) * epsilon))
        _ = _ := by rw [Nat.cast_add, Nat.cast_one, add_mul, one_mul, add_comm]

theorem allocation_1024 : (1024 : Rat) * ((1 : Rat) / (2 : Rat) ^ 138) = (1 : Rat) / (2 : Rat) ^ 128 := by
  decide +kernel

theorem engineering_128_bound (step : ∀ state, Choice state → Option State) (valid : State → Prop)
    (closed : ∀ state, valid state → ∀ choice next, step state choice = some next → valid next)
    (positive : ∀ state, valid state → 0 < Fintype.card (Choice state))
    (hazard : ∀ state, valid state →
      ((badChoices Choice step state).card : Rat) / (Fintype.card (Choice state) : Rat) ≤ (1 : Rat) / (2 : Rat) ^ 138)
    (count : Nat) (countBound : count ≤ 1024) (state : State) (admitted : valid state) :
    failureProbability Choice step count state ≤ (1 : Rat) / (2 : Rat) ^ 128 := by
  have epsilonNonnegative : (0 : Rat) ≤ (1 : Rat) / (2 : Rat) ^ 138 := by decide +kernel
  calc
    _ ≤ (count : Rat) * ((1 : Rat) / (2 : Rat) ^ 138) :=
      failure_bound Choice step valid closed positive _ epsilonNonnegative hazard count state admitted
    _ ≤ (1024 : Rat) * ((1 : Rat) / (2 : Rat) ^ 138) :=
      mul_le_mul_of_nonneg_right (by exact_mod_cast countBound) epsilonNonnegative
    _ = _ := allocation_1024

end Cryptopals.CollisionFiniteProcess
