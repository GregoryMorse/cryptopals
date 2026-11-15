import MD4StepWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4StepLoops55

open MD4StepWork55
variable {State Index : Type}

theorem bind_result {α β : Type} (before : Report α) (next : α → Report β)
    (initial : α) (model : α → β) (sameInitial : before.value = initial)
    (sameNext : ∀ state, (next state).value = model state) :
    (bind before next).value = model initial := by
  rw [bind_value, sameNext, sameInitial]

theorem bind_forward_bound {α β : Type} (before : Report α) (next : α → Report β)
    (firstCap nextCap : Nat) (firstBound : before.forward ≤ firstCap)
    (nextBound : ∀ state, (next state).forward ≤ nextCap) :
    (bind before next).forward ≤ firstCap + nextCap :=
  Nat.add_le_add firstBound (nextBound before.value)

theorem bind_inverse_bound {α β : Type} (before : Report α) (next : α → Report β)
    (firstCap nextCap : Nat) (firstBound : before.inverse ≤ firstCap)
    (nextBound : ∀ state, (next state).inverse ≤ nextCap) :
    (bind before next).inverse ≤ firstCap + nextCap :=
  Nat.add_le_add firstBound (nextBound before.value)

def fold (step : State → Index → Report State) (initial : State) : List Index → Report State
  | [] => pure initial
  | index :: rest => bind (step initial index) (fun next => fold step next rest)

theorem fold_result (step : State → Index → Report State) (model : State → Index → State)
    (same : ∀ state index, (step state index).value = model state index)
    (initial : State) (indices : List Index) :
    (fold step initial indices).value = indices.foldl model initial := by
  induction indices generalizing initial with
  | nil => rfl
  | cons index rest ih =>
      simp only [fold, bind_value, same, List.foldl_cons, ih]

theorem fold_forward (step : State → Index → Report State) (cap : Index → Nat)
    (bounded : ∀ state index, (step state index).forward ≤ cap index)
    (initial : State) (indices : List Index) :
    (fold step initial indices).forward ≤ (indices.map cap).sum := by
  induction indices generalizing initial with
  | nil => exact Nat.le_refl _
  | cons index rest ih =>
      simp only [fold, bind_forward, List.map_cons, List.sum_cons]
      exact Nat.add_le_add (bounded initial index) (ih _)

theorem fold_inverse (step : State → Index → Report State) (cap : Index → Nat)
    (bounded : ∀ state index, (step state index).inverse ≤ cap index)
    (initial : State) (indices : List Index) :
    (fold step initial indices).inverse ≤ (indices.map cap).sum := by
  induction indices generalizing initial with
  | nil => exact Nat.le_refl _
  | cons index rest ih =>
      simp only [fold, bind_inverse, List.map_cons, List.sum_cons]
      exact Nat.add_le_add (bounded initial index) (ih _)

end Cryptopals.MD4StepLoops55
