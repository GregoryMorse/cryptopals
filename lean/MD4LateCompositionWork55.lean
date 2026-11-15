import MD4StepLoops55
import MD4OptionWork55

set_option autoImplicit false
set_option Elab.async false

/-! Generic pure-stage composition and source regrouping for preparation. -/
namespace Cryptopals.MD4LateCompositionWork55

open MD4StepWork55
variable {α : Type}

def four (a b c d : α → Report α) (initial : α) : Report α :=
  bind (a initial) (fun next => bind (b next) (fun later => bind (c later) d))

abbrev source (a b c d : α → α) (initial : α) : α := d (c (b (a initial)))

theorem four_result (a b c d : α → Report α) (ma mb mc md : α → α)
    (ha : ∀ value, (a value).value = ma value) (hb : ∀ value, (b value).value = mb value)
    (hc : ∀ value, (c value).value = mc value) (hd : ∀ value, (d value).value = md value)
    (initial : α) : (four a b c d initial).value = source ma mb mc md initial := by
  simp only [four, bind_value, ha, hb, hc, hd, source]

theorem four_forward (a b c d : α → Report α) (ca cb cc cd : Nat)
    (ha : ∀ value, (a value).forward ≤ ca) (hb : ∀ value, (b value).forward ≤ cb)
    (hc : ∀ value, (c value).forward ≤ cc) (hd : ∀ value, (d value).forward ≤ cd)
    (initial : α) : (four a b c d initial).forward ≤ ca + (cb + (cc + cd)) := by
  unfold four
  apply MD4StepLoops55.bind_forward_bound _ _ ca (cb + (cc + cd)) (ha initial)
  intro next
  apply MD4StepLoops55.bind_forward_bound _ _ cb (cc + cd) (hb next)
  intro later
  exact MD4StepLoops55.bind_forward_bound _ _ cc cd (hc later) hd

theorem four_inverse (a b c d : α → Report α) (ca cb cc cd : Nat)
    (ha : ∀ value, (a value).inverse ≤ ca) (hb : ∀ value, (b value).inverse ≤ cb)
    (hc : ∀ value, (c value).inverse ≤ cc) (hd : ∀ value, (d value).inverse ≤ cd)
    (initial : α) : (four a b c d initial).inverse ≤ ca + (cb + (cc + cd)) := by
  unfold four
  apply MD4StepLoops55.bind_inverse_bound _ _ ca (cb + (cc + cd)) (ha initial)
  intro next
  apply MD4StepLoops55.bind_inverse_bound _ _ cb (cc + cd) (hb next)
  intro later
  exact MD4StepLoops55.bind_inverse_bound _ _ cc cd (hc later) hd

theorem fold_two {I : Type} (step : α → I → α) (initial : α) (a b : I) :
    [a,b].foldl step initial = step (step initial a) b := rfl

theorem fold_three {I : Type} (step : α → I → α) (initial : α) (a b c : I) :
    [a,b,c].foldl step initial = step (step (step initial a) b) c := rfl

theorem map_accept {β : Type} (before : Report (Option α)) (next : α → Report β)
    (value : α) (accepted : before.value = some value) :
    (MD4OptionWork55.map before next).value = some (next value).value := by
  exact MD4OptionWork55.map_result before next (some value) (fun state => (next state).value)
    accepted (fun _ => rfl)

theorem regroup_map (before : Option α) (a b : α → Option α) (late : α → α) :
    ((before.bind a).bind b).map late = before.bind (fun first => (a first).bind (fun next => (b next).map late)) := by
  cases before with
  | none => rfl
  | some value =>
      simp only [Option.bind_some]
      cases a value with
      | none => simp only [Option.bind_none, Option.map_none]
      | some next => simp only [Option.bind_some]

end Cryptopals.MD4LateCompositionWork55
