import MD4StepWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4OptionWork55

open MD4StepWork55
variable {α β : Type}

def map (before : Report (Option α)) (next : α → Report β) : Report (Option β) :=
  match before.value with
  | none => ⟨none, before.forward, before.inverse⟩
  | some value =>
      let after := next value
      ⟨some after.value, before.forward + after.forward, before.inverse + after.inverse⟩

theorem map_result (before : Report (Option α)) (next : α → Report β)
    (source : Option α) (model : α → β) (same : before.value = source)
    (nextSame : ∀ value, (next value).value = model value) :
    (map before next).value = source.map model := by
  rw [← same]
  unfold map
  cases before.value with
  | none => rfl
  | some value => simp only [nextSame, Option.map_some]

theorem map_forward (before : Report (Option α)) (next : α → Report β)
    (firstCap nextCap : Nat) (firstBound : before.forward ≤ firstCap)
    (nextBound : ∀ value, (next value).forward ≤ nextCap) :
    (map before next).forward ≤ firstCap + nextCap := by
  unfold map
  cases before.value with
  | none => exact Nat.le_trans firstBound (Nat.le_add_right _ _)
  | some value => exact Nat.add_le_add firstBound (nextBound value)

theorem map_inverse (before : Report (Option α)) (next : α → Report β)
    (firstCap nextCap : Nat) (firstBound : before.inverse ≤ firstCap)
    (nextBound : ∀ value, (next value).inverse ≤ nextCap) :
    (map before next).inverse ≤ firstCap + nextCap := by
  unfold map
  cases before.value with
  | none => exact Nat.le_trans firstBound (Nat.le_add_right _ _)
  | some value => exact Nat.add_le_add firstBound (nextBound value)

end Cryptopals.MD4OptionWork55
