import MD4BooleanWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4VerifierControlWork55

open MD4StepWork55
variable {Item : Type}

theorem sum_replicate (count value : Nat) : (List.replicate count value).sum = count * value := by
  induction count with
  | zero => simp only [List.replicate_zero, List.sum_nil, Nat.zero_mul]
  | succ count ih => simp only [List.replicate_succ, List.sum_cons, ih, Nat.succ_mul, Nat.add_comm]

theorem decide_conjunction (p q : Prop) [Decidable p] [Decidable q] :
    decide (p ∧ q) = (decide p && decide q) := by
  by_cases hp : p <;> by_cases hq : q <;> simp only [hp, hq, decide_true, decide_false,
    and_self, false_and, and_false, Bool.true_and, Bool.false_and]

/-- The second operand is evaluated only when the first accepts. -/
def conjoin (left : Report Bool) (right : Unit → Report Bool) : Report Bool :=
  if left.value then
    let after := right ()
    ⟨after.value, left.forward + after.forward, left.inverse + after.inverse⟩
  else ⟨false, left.forward, left.inverse⟩

theorem conjoin_result (left : Report Bool) (right : Unit → Report Bool) :
    (conjoin left right).value = (left.value && (right ()).value) := by
  cases observed : left.value <;> simp only [conjoin, observed, Bool.false_eq_true,
    ↓reduceIte, Bool.false_and, Bool.true_and]

theorem conjoin_forward (left : Report Bool) (right : Unit → Report Bool)
    (a b : Nat) (first : left.forward ≤ a) (second : (right ()).forward ≤ b) :
    (conjoin left right).forward ≤ a + b := by
  cases observed : left.value <;> simp only [conjoin, observed, Bool.false_eq_true, ↓reduceIte]
  · exact Nat.le_trans first (Nat.le_add_right _ _)
  · exact Nat.add_le_add first second

theorem conjoin_inverse (left : Report Bool) (right : Unit → Report Bool)
    (a b : Nat) (first : left.inverse ≤ a) (second : (right ()).inverse ≤ b) :
    (conjoin left right).inverse ≤ a + b := by
  cases observed : left.value <;> simp only [conjoin, observed, Bool.false_eq_true, ↓reduceIte]
  · exact Nat.le_trans first (Nat.le_add_right _ _)
  · exact Nat.add_le_add first second

def scan (check : Item → Report Bool) : List Item → Report Bool
  | [] => pure true
  | item :: rest => conjoin (check item) (fun _ => scan check rest)

theorem scan_result (check : Item → Report Bool) (model : Item → Bool)
    (same : ∀ item, (check item).value = model item) (items : List Item) :
    (scan check items).value = items.all model := by
  induction items with
  | nil => rfl
  | cons item rest ih =>
      simp only [scan, conjoin_result, same, ih, List.all_cons]

theorem scan_forward (check : Item → Report Bool) (cap : Item → Nat)
    (bounded : ∀ item, (check item).forward ≤ cap item) (items : List Item) :
    (scan check items).forward ≤ (items.map cap).sum := by
  induction items with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      exact conjoin_forward _ _ _ _ (bounded item) ih

theorem scan_inverse (check : Item → Report Bool) (cap : Item → Nat)
    (bounded : ∀ item, (check item).inverse ≤ cap item) (items : List Item) :
    (scan check items).inverse ≤ (items.map cap).sum := by
  induction items with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      exact conjoin_inverse _ _ _ _ (bounded item) ih

end Cryptopals.MD4VerifierControlWork55
