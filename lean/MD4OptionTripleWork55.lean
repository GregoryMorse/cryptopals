import MD4OptionChainWork55

set_option autoImplicit false
set_option Elab.async false

/-! Three source-ordered optional stages. All reached failure work is paid. -/
namespace Cryptopals.MD4OptionTripleWork55

open MD4StepWork55
variable {α : Type}

theorem bind_model_result {β : Type} (before : Report (Option α)) (next : α → Report (Option β))
    (model : Option α) (nextModel : α → Option β)
    (same : before.value = model) (nextSame : ∀ value, (next value).value = nextModel value) :
    (MD4OptionChainWork55.bind before next).value = model.bind nextModel := by
  simp only [MD4OptionChainWork55.bind_result, same, nextSame]

theorem bind_accept {β : Type} (before : Report (Option α)) (next : α → Report (Option β))
    (value : α) (final : β) (same : before.value = some value)
    (accepted : (next value).value = some final) :
    (MD4OptionChainWork55.bind before next).value = some final := by
  simp only [MD4OptionChainWork55.bind_result, same, Option.bind_some, accepted]

def run (a b c : α → Report (Option α)) (initial : α) : Report (Option α) :=
  MD4OptionChainWork55.bind (a initial)
    (fun next => MD4OptionChainWork55.bind (b next) c)

def source (a b c : α → Option α) (initial : α) : Option α :=
  (a initial).bind (fun next => (b next).bind c)

theorem result (a b c : α → Report (Option α)) (initial : α) :
    (run a b c initial).value = (a initial).value.bind
      (fun next => (b next).value.bind (fun final => (c final).value)) := by
  simp only [run, MD4OptionChainWork55.bind_result]

theorem model_result (a b c : α → Report (Option α)) (ma mb mc : α → Option α)
    (ha : ∀ value, (a value).value = ma value)
    (hb : ∀ value, (b value).value = mb value)
    (hc : ∀ value, (c value).value = mc value) (initial : α) :
    (run a b c initial).value = source ma mb mc initial := by
  simp only [result, source, ha, hb, hc]

theorem forward (a b c : α → Report (Option α)) (ca cb cc : Nat)
    (ha : ∀ value, (a value).forward ≤ ca) (hb : ∀ value, (b value).forward ≤ cb)
    (hc : ∀ value, (c value).forward ≤ cc) (initial : α) :
    (run a b c initial).forward ≤ ca + (cb + cc) := by
  unfold run
  apply MD4OptionChainWork55.bind_forward _ _ ca (cb + cc) (ha initial)
  intro next
  exact MD4OptionChainWork55.bind_forward _ _ cb cc (hb next) hc

theorem inverse (a b c : α → Report (Option α)) (ca cb cc : Nat)
    (ha : ∀ value, (a value).inverse ≤ ca) (hb : ∀ value, (b value).inverse ≤ cb)
    (hc : ∀ value, (c value).inverse ≤ cc) (initial : α) :
    (run a b c initial).inverse ≤ ca + (cb + cc) := by
  unfold run
  apply MD4OptionChainWork55.bind_inverse _ _ ca (cb + cc) (ha initial)
  intro next
  exact MD4OptionChainWork55.bind_inverse _ _ cb cc (hb next) hc

end Cryptopals.MD4OptionTripleWork55
