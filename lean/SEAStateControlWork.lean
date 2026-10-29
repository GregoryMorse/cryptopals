import SEAStateResult

set_option autoImplicit false

/-! Administrative control prices around once-only actions. Pricing an
already evaluated result never executes the action again, including on
failure. Returned-value strengthening is separate from the work bound. -/
namespace Cryptopals.SEAStateControlWork

open SEAStateResult

def pay {T S : Type} (work : Nat) (action : Action T S) : Action T S := fun state =>
  let done := action state
  {done with cost := done.cost+work}

theorem pay_value {T S : Type} (work : Nat) (action : Action T S) (state : S) :
    (pay work action state).value=(action state).value := rfl

theorem pay_bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (work allowance bodyBudget : Nat) (action : Action T S)
    (bounded : Bounded valid invariant bodyBudget action) (within : work ≤ allowance) :
    Bounded valid invariant (bodyBudget+allowance) (pay work action) := by
  refine ⟨?_,?_⟩
  · intro state good
    have body := bounded.1 state good
    change (action state).cost+work ≤ _
    omega
  · exact bounded.2

theorem pay_retains {T S : Type} (work : Nat) (action : Action T S) (state : S) :
    (action state).cost ≤ (pay work action state).cost := by
  change (action state).cost ≤ (action state).cost+work
  omega

theorem strengthen_bounded {T S : Type} (valid extra : T → Prop) (invariant : S → Prop)
    (budget : Nat) (action : Action T S) (bounded : Bounded valid invariant budget action)
    (law : ∀ state, invariant state → ∀ value, (action state).value=some value → extra value) :
    Bounded (fun value => valid value ∧ extra value) invariant budget action :=
  ⟨bounded.1,ensures_strengthen valid invariant action bounded.2 extra law⟩

end Cryptopals.SEAStateControlWork
