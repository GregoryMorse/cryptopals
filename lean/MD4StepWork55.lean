import Std

set_option autoImplicit false
set_option Elab.async false

/-! Forward and inverse word-step schedules. Bit masks, byte conversion,
memory access and control operations are deliberately separate units. -/
namespace Cryptopals.MD4StepWork55

variable {α β State : Type}

structure Report (α : Type) where
  value : α
  forward : Nat
  inverse : Nat

def pure (value : α) : Report α := ⟨value, 0, 0⟩

def bind (before : Report α) (next : α → Report β) : Report β :=
  let after := next before.value
  ⟨after.value, before.forward + after.forward, before.inverse + after.inverse⟩

theorem bind_value (before : Report α) (next : α → Report β) :
    (bind before next).value = (next before.value).value := rfl

theorem bind_forward (before : Report α) (next : α → Report β) :
    (bind before next).forward = before.forward + (next before.value).forward := rfl

theorem bind_inverse (before : Report α) (next : α → Report β) :
    (bind before next).inverse = before.inverse + (next before.value).inverse := rfl

def walk (step : Nat → State → State) (initial : State) : Nat → Report State
  | 0 => ⟨initial, 0, 0⟩
  | count + 1 =>
      let before := walk step initial count
      ⟨step count before.value, before.forward + 1, before.inverse⟩

theorem walk_forward (step : Nat → State → State) (initial : State) (count : Nat) :
    (walk step initial count).forward = count := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [walk, ih]

theorem walk_inverse (step : Nat → State → State) (initial : State) (count : Nat) :
    (walk step initial count).inverse = 0 := by
  induction count with
  | zero => rfl
  | succ count ih => exact ih

def price (forwardPrice inversePrice : Nat) (report : Report α) : Nat :=
  forwardPrice * report.forward + inversePrice * report.inverse

theorem price_of_exact_counts (report : Report α) (forwardCount inverseCount : Nat)
    (forwards : report.forward = forwardCount) (inverses : report.inverse = inverseCount)
    (forwardPrice inversePrice : Nat) :
    price forwardPrice inversePrice report =
      forwardPrice * forwardCount + inversePrice * inverseCount := by
  simp only [price, forwards, inverses]

end Cryptopals.MD4StepWork55
