import MD4StepWork55
import MD4StepLoops55

set_option autoImplicit false
set_option Elab.async false

/-! Conservative eager conjunction prices, and the actual lazy guarded
edit controller. All constituent checks are charged; short-circuiting can
only reduce the conjunction work. Pure word/byte/control prices are separate. -/
namespace Cryptopals.MD4BooleanWork55

open MD4StepWork55
variable {State : Type}

def test {α : Type} (value : Report α) (predicate : α → Bool) : Report Bool :=
  ⟨predicate value.value, value.forward, value.inverse⟩

theorem test_result {α : Type} (value : Report α) (predicate : α → Bool) :
    (test value predicate).value = predicate value.value := rfl

theorem test_forward {α : Type} (value : Report α) (predicate : α → Bool) :
    (test value predicate).forward = value.forward := rfl

theorem test_inverse {α : Type} (value : Report α) (predicate : α → Bool) :
    (test value predicate).inverse = value.inverse := rfl

def pair {α β : Type} (left : Report α) (right : Report β)
    (predicate : α → β → Bool) : Report Bool :=
  ⟨predicate left.value right.value, left.forward + right.forward, left.inverse + right.inverse⟩

theorem pair_result {α β : Type} (left : Report α) (right : Report β) (predicate : α → β → Bool) :
    (pair left right predicate).value = predicate left.value right.value := rfl

theorem pair_forward {α β : Type} (left : Report α) (right : Report β) (predicate : α → β → Bool) :
    (pair left right predicate).forward = left.forward + right.forward := rfl

theorem pair_inverse {α β : Type} (left : Report α) (right : Report β) (predicate : α → β → Bool) :
    (pair left right predicate).inverse = left.inverse + right.inverse := rfl

theorem truth_of_eq_decide (value : Bool) (p : Prop) [Decidable p] (same : value = decide p) :
    value = true ↔ p := by
  simp only [same, decide_eq_true_eq]

theorem pair_spec {α : Type} (left right : Report α) (predicate : α → α → Prop)
    [DecidableRel predicate] (leftModel rightModel : α)
    (leftSame : left.value = leftModel) (rightSame : right.value = rightModel) :
    (pair left right (fun a b => decide (predicate a b))).value = true ↔ predicate leftModel rightModel := by
  simp only [pair_result, leftSame, rightSame, decide_eq_true_eq]

def all (checks : List (Report Bool)) : Report Bool :=
  ⟨(checks.map Report.value).all id,
    (checks.map Report.forward).sum, (checks.map Report.inverse).sum⟩

theorem all_result (checks : List (Report Bool)) :
    (all checks).value = (checks.map Report.value).all id := rfl

theorem all_forward (checks : List (Report Bool)) :
    (all checks).forward = (checks.map Report.forward).sum := rfl

theorem all_inverse (checks : List (Report Bool)) :
    (all checks).inverse = (checks.map Report.inverse).sum := rfl

def shortAll : List (Unit → Report Bool) → Report Bool
  | [] => pure true
  | first :: rest =>
      let current := first ()
      if current.value then
        let later := shortAll rest
        ⟨later.value, current.forward + later.forward, current.inverse + later.inverse⟩
      else ⟨false, current.forward, current.inverse⟩

theorem short_all_result (checks : List (Unit → Report Bool)) :
    (shortAll checks).value = (all (checks.map (fun check => check ()))).value := by
  induction checks with
  | nil => rfl
  | cons first rest ih =>
      simp only [shortAll, all_result, List.map_cons, List.all_cons]
      cases tested : (first ()).value with
      | false => simp only [Bool.false_eq_true, ↓reduceIte, id, Bool.false_and]
      | true => simpa only [all_result, ↓reduceIte, id, Bool.true_and] using ih

theorem short_all_five_spec (a b c d e : Unit → Report Bool) :
    (shortAll [a,b,c,d,e]).value = true ↔
      (a ()).value = true ∧ (b ()).value = true ∧ (c ()).value = true ∧
        (d ()).value = true ∧ (e ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

theorem short_all_forward (checks : List (Unit → Report Bool)) :
    (shortAll checks).forward ≤ (all (checks.map (fun check => check ()))).forward := by
  induction checks with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      simp only [all_forward] at ih
      simp only [shortAll, all_forward, List.map_cons, List.sum_cons]
      cases tested : (first ()).value with
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact Nat.le_add_right _ _
      | true => simp only [↓reduceIte]; exact Nat.add_le_add_left ih _

theorem short_all_inverse (checks : List (Unit → Report Bool)) :
    (shortAll checks).inverse ≤ (all (checks.map (fun check => check ()))).inverse := by
  induction checks with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      simp only [all_inverse] at ih
      simp only [shortAll, all_inverse, List.map_cons, List.sum_cons]
      cases tested : (first ()).value with
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact Nat.le_add_right _ _
      | true => simp only [↓reduceIte]; exact Nat.add_le_add_left ih _

def guarded (skip : Report Bool) (ready : Unit → Report Bool) (edit : Unit → Report State)
    (check : State → Report Bool) (original : State) : Report (Option State) :=
  if skip.value then ⟨some original, skip.forward, skip.inverse⟩
  else
    let gate := ready ()
    if gate.value then
      let changed := edit ()
      let checked := check changed.value
      ⟨if checked.value then some changed.value else none,
        skip.forward + gate.forward + changed.forward + checked.forward,
        skip.inverse + gate.inverse + changed.inverse + checked.inverse⟩
    else ⟨none, skip.forward + gate.forward, skip.inverse + gate.inverse⟩

theorem guarded_result (skip : Report Bool) (ready : Unit → Report Bool)
    (edit : Unit → Report State) (check : State → Report Bool) (original changed : State)
    (skipValue readyValue : Bool) (checkValue : State → Bool)
    (skipSame : skip.value = skipValue) (readySame : (ready ()).value = readyValue)
    (editSame : (edit ()).value = changed) (checkSame : ∀ state, (check state).value = checkValue state) :
    (guarded skip ready edit check original).value =
      if skipValue then some original else
        if readyValue then (if checkValue changed then some changed else none) else none := by
  simp only [guarded, skipSame, readySame, editSame, checkSame]
  cases skipValue <;> cases readyValue <;> rfl

theorem bool_eq_decide_of_iff (value : Bool) (p : Prop) [Decidable p]
    (valid : value = true ↔ p) : value = decide p := by
  by_cases positive : p
  · simpa only [positive, decide_true] using valid.mpr positive
  · cases value with
    | false => simp [positive]
    | true => exact False.elim (positive (valid.mp rfl))

def choose (skip : Report Bool) (edit : Unit → Report State) (original : State) : Report State :=
  bind skip (fun flag => if flag then pure original else edit ())

theorem choose_result (skip : Report Bool) (edit : Unit → Report State) (original changed : State)
    (p : Prop) [Decidable p] (valid : skip.value = true ↔ p) (same : (edit ()).value = changed) :
    (choose skip edit original).value = if p then original else changed := by
  have selected := bool_eq_decide_of_iff skip.value p valid
  by_cases positive : p
  · simp only [choose, bind_value, selected, positive, decide_true, ↓reduceIte, MD4StepWork55.pure]
  · simp only [choose, bind_value, selected, positive, decide_false, Bool.false_eq_true, ↓reduceIte, same]

theorem choose_forward (skip : Report Bool) (edit : Unit → Report State) (original : State)
    (skipCap editCap : Nat) (skipBound : skip.forward ≤ skipCap) (editBound : (edit ()).forward ≤ editCap) :
    (choose skip edit original).forward ≤ skipCap + editCap := by
  apply MD4StepLoops55.bind_forward_bound _ _ skipCap editCap skipBound
  intro flag
  cases flag with
  | false => simpa only [Bool.false_eq_true, ↓reduceIte] using editBound
  | true => exact Nat.zero_le _

theorem choose_inverse (skip : Report Bool) (edit : Unit → Report State) (original : State)
    (skipCap editCap : Nat) (skipBound : skip.inverse ≤ skipCap) (editBound : (edit ()).inverse ≤ editCap) :
    (choose skip edit original).inverse ≤ skipCap + editCap := by
  apply MD4StepLoops55.bind_inverse_bound _ _ skipCap editCap skipBound
  intro flag
  cases flag with
  | false => simpa only [Bool.false_eq_true, ↓reduceIte] using editBound
  | true => exact Nat.zero_le _

theorem guarded_result_iff (skip : Report Bool) (ready : Unit → Report Bool)
    (edit : Unit → Report State) (check : State → Report Bool) (original changed : State)
    (skipProp readyProp : Prop) [Decidable skipProp] [Decidable readyProp]
    (checkProp : State → Prop) [DecidablePred checkProp]
    (skipValid : skip.value = true ↔ skipProp) (readyValid : (ready ()).value = true ↔ readyProp)
    (editSame : (edit ()).value = changed)
    (checkValid : ∀ state, (check state).value = true ↔ checkProp state) :
    (guarded skip ready edit check original).value =
      if skipProp then some original else
        if readyProp then (if checkProp changed then some changed else none) else none := by
  have same := guarded_result skip ready edit check original changed (decide skipProp) (decide readyProp)
    (fun state => decide (checkProp state))
    (bool_eq_decide_of_iff _ _ skipValid) (bool_eq_decide_of_iff _ _ readyValid) editSame
    (fun state => bool_eq_decide_of_iff _ _ (checkValid state))
  simpa only [decide_eq_true_eq] using same

theorem guarded_forward (skip : Report Bool) (ready : Unit → Report Bool)
    (edit : Unit → Report State) (check : State → Report Bool) (original : State)
    (skipCap readyCap editCap checkCap : Nat)
    (skipBound : skip.forward ≤ skipCap) (readyBound : (ready ()).forward ≤ readyCap)
    (editBound : (edit ()).forward ≤ editCap) (checkBound : ∀ state, (check state).forward ≤ checkCap) :
    (guarded skip ready edit check original).forward ≤ skipCap + readyCap + editCap + checkCap := by
  have checked := checkBound (edit ()).value
  by_cases skipped : skip.value = true
  · simp only [guarded, skipped, ↓reduceIte]; omega
  · by_cases allowed : (ready ()).value = true
    · simp only [guarded, skipped, Bool.false_eq_true, ↓reduceIte, allowed]; omega
    · simp only [guarded, skipped, Bool.false_eq_true, ↓reduceIte, allowed]; omega

theorem guarded_inverse (skip : Report Bool) (ready : Unit → Report Bool)
    (edit : Unit → Report State) (check : State → Report Bool) (original : State)
    (skipCap readyCap editCap checkCap : Nat)
    (skipBound : skip.inverse ≤ skipCap) (readyBound : (ready ()).inverse ≤ readyCap)
    (editBound : (edit ()).inverse ≤ editCap) (checkBound : ∀ state, (check state).inverse ≤ checkCap) :
    (guarded skip ready edit check original).inverse ≤ skipCap + readyCap + editCap + checkCap := by
  have checked := checkBound (edit ()).value
  by_cases skipped : skip.value = true
  · simp only [guarded, skipped, ↓reduceIte]; omega
  · by_cases allowed : (ready ()).value = true
    · simp only [guarded, skipped, Bool.false_eq_true, ↓reduceIte, allowed]; omega
    · simp only [guarded, skipped, Bool.false_eq_true, ↓reduceIte, allowed]; omega

end Cryptopals.MD4BooleanWork55
