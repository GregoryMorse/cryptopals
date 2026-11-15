import MD4OptionWork55

set_option autoImplicit false
set_option Elab.async false

/-! Counted optional-result sequencing, including failed prefixes. -/
namespace Cryptopals.MD4OptionChainWork55

open MD4StepWork55
variable {α β : Type}

/-- Pointwise correspondence of two equally long finite schedules. -/
inductive Matches (relation : α → β → Prop) : List α → List β → Prop
  | nil : Matches relation [] []
  | cons {a : α} {b : β} {as : List α} {bs : List β} :
      relation a b → Matches relation as bs → Matches relation (a :: as) (b :: bs)

def bind (before : Report (Option α)) (next : α → Report (Option β)) : Report (Option β) :=
  match before.value with
  | none => ⟨none, before.forward, before.inverse⟩
  | some value =>
      let after := next value
      ⟨after.value, before.forward + after.forward, before.inverse + after.inverse⟩

theorem bind_result (before : Report (Option α)) (next : α → Report (Option β)) :
    (bind before next).value = before.value.bind (fun value => (next value).value) := by
  unfold bind
  cases before.value <;> rfl

theorem bind_forward (before : Report (Option α)) (next : α → Report (Option β))
    (beforeCap nextCap : Nat) (beforeBound : before.forward ≤ beforeCap)
    (nextBound : ∀ value, (next value).forward ≤ nextCap) :
    (bind before next).forward ≤ beforeCap + nextCap := by
  unfold bind
  cases before.value with
  | none => exact Nat.le_trans beforeBound (Nat.le_add_right _ _)
  | some value => exact Nat.add_le_add beforeBound (nextBound value)

theorem bind_inverse (before : Report (Option α)) (next : α → Report (Option β))
    (beforeCap nextCap : Nat) (beforeBound : before.inverse ≤ beforeCap)
    (nextBound : ∀ value, (next value).inverse ≤ nextCap) :
    (bind before next).inverse ≤ beforeCap + nextCap := by
  unfold bind
  cases before.value with
  | none => exact Nat.le_trans beforeBound (Nat.le_add_right _ _)
  | some value => exact Nat.add_le_add beforeBound (nextBound value)

def chain : List (α → Report (Option α)) → α → Report (Option α)
  | [], initial => pure (some initial)
  | step :: rest, initial => bind (step initial) (chain rest)

def source : List (α → Option α) → α → Option α
  | [], initial => some initial
  | step :: rest, initial => (step initial).bind (source rest)

theorem chain_result (steps : List (α → Report (Option α))) (models : List (α → Option α))
    (same : Matches (fun step model => ∀ value, (step value).value = model value) steps models)
    (initial : α) : (chain steps initial).value = source models initial := by
  induction same generalizing initial with
  | nil => rfl
  | @cons step model steps models head tail ih =>
      simp only [chain, source, bind_result, head]
      congr 1
      funext value
      exact ih value

theorem chain_forward (steps : List (α → Report (Option α))) (caps : List Nat)
    (bounded : Matches (fun step cap => ∀ value, (step value).forward ≤ cap) steps caps)
    (initial : α) : (chain steps initial).forward ≤ caps.sum := by
  induction bounded generalizing initial with
  | nil => exact Nat.le_refl _
  | @cons step cap steps caps head tail ih =>
      exact bind_forward (step initial) (chain steps) cap caps.sum (head initial) ih

theorem chain_inverse (steps : List (α → Report (Option α))) (caps : List Nat)
    (bounded : Matches (fun step cap => ∀ value, (step value).inverse ≤ cap) steps caps)
    (initial : α) : (chain steps initial).inverse ≤ caps.sum := by
  induction bounded generalizing initial with
  | nil => exact Nat.le_refl _
  | @cons step cap steps caps head tail ih =>
      exact bind_inverse (step initial) (chain steps) cap caps.sum (head initial) ih

def six (a b c d e f : α → Report (Option α)) (initial : α) : Report (Option α) :=
  bind (a initial) (fun second => bind (b second) (fun third => bind (c third)
    (fun fourth => bind (d fourth) (fun fifth => bind (e fifth) f))))

def sixSource (a b c d e f : α → Option α) (initial : α) : Option α :=
  (a initial).bind (fun second => (b second).bind (fun third =>
    (c third).bind (fun fourth => (d fourth).bind (fun fifth => (e fifth).bind f))))

theorem six_result (a b c d e f : α → Report (Option α)) (initial : α) :
    (six a b c d e f initial).value = (a initial).value.bind (fun second =>
      (b second).value.bind (fun third => (c third).value.bind (fun fourth =>
        (d fourth).value.bind (fun fifth => (e fifth).value.bind (fun sixth => (f sixth).value))))) := by
  simp only [six, bind_result]

theorem six_model_result (a b c d e f : α → Report (Option α))
    (ma mb mc md me mf : α → Option α)
    (ha : ∀ value, (a value).value = ma value) (hb : ∀ value, (b value).value = mb value)
    (hc : ∀ value, (c value).value = mc value) (hd : ∀ value, (d value).value = md value)
    (he : ∀ value, (e value).value = me value) (hf : ∀ value, (f value).value = mf value)
    (initial : α) : (six a b c d e f initial).value = sixSource ma mb mc md me mf initial := by
  simp only [six_result, ha, hb, hc, hd, he, hf, sixSource]

theorem six_forward (a b c d e f : α → Report (Option α)) (ca cb cc cd ce cf : Nat)
    (ha : ∀ value, (a value).forward ≤ ca) (hb : ∀ value, (b value).forward ≤ cb)
    (hc : ∀ value, (c value).forward ≤ cc) (hd : ∀ value, (d value).forward ≤ cd)
    (he : ∀ value, (e value).forward ≤ ce) (hf : ∀ value, (f value).forward ≤ cf)
    (initial : α) : (six a b c d e f initial).forward ≤ ca + (cb + (cc + (cd + (ce + cf)))) := by
  unfold six
  apply bind_forward _ _ ca (cb + (cc + (cd + (ce + cf)))) (ha initial)
  intro second
  apply bind_forward _ _ cb (cc + (cd + (ce + cf))) (hb second)
  intro third
  apply bind_forward _ _ cc (cd + (ce + cf)) (hc third)
  intro fourth
  apply bind_forward _ _ cd (ce + cf) (hd fourth)
  intro fifth
  exact bind_forward _ _ ce cf (he fifth) hf

theorem six_inverse (a b c d e f : α → Report (Option α)) (ca cb cc cd ce cf : Nat)
    (ha : ∀ value, (a value).inverse ≤ ca) (hb : ∀ value, (b value).inverse ≤ cb)
    (hc : ∀ value, (c value).inverse ≤ cc) (hd : ∀ value, (d value).inverse ≤ cd)
    (he : ∀ value, (e value).inverse ≤ ce) (hf : ∀ value, (f value).inverse ≤ cf)
    (initial : α) : (six a b c d e f initial).inverse ≤ ca + (cb + (cc + (cd + (ce + cf)))) := by
  unfold six
  apply bind_inverse _ _ ca (cb + (cc + (cd + (ce + cf)))) (ha initial)
  intro second
  apply bind_inverse _ _ cb (cc + (cd + (ce + cf))) (hb second)
  intro third
  apply bind_inverse _ _ cc (cd + (ce + cf)) (hc third)
  intro fourth
  apply bind_inverse _ _ cd (ce + cf) (hd fourth)
  intro fifth
  exact bind_inverse _ _ ce cf (he fifth) hf

end Cryptopals.MD4OptionChainWork55
