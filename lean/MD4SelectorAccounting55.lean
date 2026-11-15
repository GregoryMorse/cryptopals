import MD4StepWork55
import MD4FiniteWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4SelectorAccounting55

open MD4StepWork55
variable {State : Type}
abbrev Selection := MD4FiniteWork55.Selection

def scan (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State) :
    List Nat → State → Report (Selection State)
  | [], _ => pure ⟨none, 0, 0⟩
  | index :: rest, baseline =>
      let changed := trial baseline index
      let gate := check changed.value
      if gate.value then
        ⟨⟨some (index, changed.value), 1, edits index⟩,
          changed.forward + gate.forward, changed.inverse + gate.inverse⟩
      else
        let later := scan trial check restore edits original rest (restore original changed.value)
        ⟨⟨later.value.result, later.value.trials + 1, later.value.edits + edits index⟩,
          changed.forward + gate.forward + later.forward, changed.inverse + gate.inverse + later.inverse⟩

def modelScan (trial : State → Nat → State) (check : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State) :
    List Nat → State → Selection State
  | [], _ => ⟨none, 0, 0⟩
  | index :: rest, baseline =>
      let changed := trial baseline index
      if check changed then ⟨some (index, changed), 1, edits index⟩
      else
        let later := modelScan trial check restore edits original rest (restore original changed)
        ⟨later.result, later.trials + 1, later.edits + edits index⟩

theorem scan_result (trial : State → Nat → Report State) (check : State → Report Bool)
    (trialModel : State → Nat → State) (checkModel : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State)
    (sameTrial : ∀ state index, (trial state index).value = trialModel state index)
    (sameCheck : ∀ state, (check state).value = checkModel state)
    (indices : List Nat) (baseline : State) :
    (scan trial check restore edits original indices baseline).value =
      modelScan trialModel checkModel restore edits original indices baseline := by
  induction indices generalizing baseline with
  | nil => rfl
  | cons index rest ih =>
      simp only [scan, modelScan, sameTrial, sameCheck]
      split
      · rfl
      · simp only [ih]

theorem scan_work (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State)
    (construction tail : Nat)
    (trialBound : ∀ state index, price 1 1 (trial state index) ≤ construction + edits index)
    (checkBound : ∀ state, price 1 1 (check state) ≤ tail)
    (indices : List Nat) (baseline : State) :
    price 1 1 (scan trial check restore edits original indices baseline) ≤
      (construction + tail) * (scan trial check restore edits original indices baseline).value.trials +
        (scan trial check restore edits original indices baseline).value.edits := by
  induction indices generalizing baseline with
  | nil => exact Nat.le_refl _
  | cons index rest ih =>
      have candidateBound := trialBound baseline index
      have gateBound := checkBound (trial baseline index).value
      have laterBound := ih (restore original (trial baseline index).value)
      simp only [price, Nat.one_mul] at candidateBound gateBound laterBound ⊢
      simp only [scan]
      split
      · simp only [Nat.mul_one]
        omega
      · simp only [Nat.mul_add, Nat.mul_one]
        omega

def select (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (indices : List Nat)
    (block : State) : Report (Selection State) :=
  let first := check block
  if first.value then ⟨⟨some (0, block), 0, 0⟩, first.forward, first.inverse⟩
  else
    let later := scan trial check restore edits block indices block
    ⟨later.value, first.forward + later.forward, first.inverse + later.inverse⟩

def modelSelect (trial : State → Nat → State) (check : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat) (indices : List Nat)
    (block : State) : Selection State :=
  if check block then ⟨some (0, block), 0, 0⟩ else modelScan trial check restore edits block indices block

theorem select_result (trial : State → Nat → Report State) (check : State → Report Bool)
    (trialModel : State → Nat → State) (checkModel : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat)
    (sameTrial : ∀ state index, (trial state index).value = trialModel state index)
    (sameCheck : ∀ state, (check state).value = checkModel state)
    (indices : List Nat) (block : State) :
    (select trial check restore edits indices block).value =
      modelSelect trialModel checkModel restore edits indices block := by
  simp only [select, modelSelect, sameCheck]
  split
  · rfl
  · exact scan_result _ _ _ _ _ _ _ sameTrial sameCheck _ _

theorem select_work (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (construction tail : Nat)
    (trialBound : ∀ state index, price 1 1 (trial state index) ≤ construction + edits index)
    (checkBound : ∀ state, price 1 1 (check state) ≤ tail)
    (indices : List Nat) (block : State) :
    price 1 1 (select trial check restore edits indices block) ≤ tail +
      (construction + tail) * (select trial check restore edits indices block).value.trials +
        (select trial check restore edits indices block).value.edits := by
  have firstBound := checkBound block
  have laterBound := scan_work trial check restore edits block construction tail trialBound checkBound indices block
  simp only [price, Nat.one_mul] at firstBound laterBound ⊢
  simp only [select]
  split
  · simpa only [Nat.mul_zero, Nat.add_zero] using firstBound
  · dsimp only
    omega

abbrev budget (construction tail : Nat) (selection : Selection State) : Nat :=
  tail + (construction + tail) * selection.trials + selection.edits

theorem model_work (report : Report (Selection State)) (model : Selection State)
    (construction tail : Nat) (same : report.value = model)
    (bound : price 1 1 report ≤ budget construction tail report.value) :
    price 1 1 report ≤ budget construction tail model := by
  rwa [same] at bound

theorem budget_43_73 (selection : Selection State) : budget 43 73 selection =
    73 * (1 + selection.trials) + 43 * selection.trials + selection.edits := by
  unfold budget
  omega

theorem engineering_budget (selection : Selection State) (count : Nat)
    (trials : selection.trials ≤ count) (edits : selection.edits ≤ 19 * selection.trials) :
    budget 43 73 selection ≤ 73 + 135 * count := by
  unfold budget
  omega

theorem result_of_model (report : Report (Selection State)) (model : Selection State)
    (source : Option (Nat × State)) (same : report.value = model) (sameSource : model.result = source) :
    report.value.result = source :=
  (congrArg (fun value : Selection State => value.result) same).trans sameSource

theorem scan_uniform_work (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State)
    (construction tail : Nat)
    (trialBound : ∀ state index, price 1 1 (trial state index) ≤ construction)
    (checkBound : ∀ state, price 1 1 (check state) ≤ tail)
    (indices : List Nat) (baseline : State) :
    price 1 1 (scan trial check restore edits original indices baseline) ≤
      (construction + tail) * indices.length := by
  induction indices generalizing baseline with
  | nil => exact Nat.le_refl _
  | cons index rest ih =>
      have current := trialBound baseline index
      have gate := checkBound (trial baseline index).value
      have later := ih (restore original (trial baseline index).value)
      simp only [price, Nat.one_mul] at current gate later ⊢
      simp only [scan, List.length_cons, Nat.mul_add, Nat.mul_one]
      split <;> dsimp only <;> omega

theorem select_uniform_work (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat) (construction tail : Nat)
    (trialBound : ∀ state index, price 1 1 (trial state index) ≤ construction)
    (checkBound : ∀ state, price 1 1 (check state) ≤ tail)
    (indices : List Nat) (block : State) :
    price 1 1 (select trial check restore edits indices block) ≤ tail + (construction + tail) * indices.length := by
  have first := checkBound block
  have later := scan_uniform_work trial check restore edits block construction tail trialBound checkBound indices block
  simp only [price, Nat.one_mul] at first later ⊢
  simp only [select]
  split <;> dsimp only <;> omega

theorem scan_source_result (trial : State → Nat → Report State) (check : State → Report Bool)
    (trialModel : State → Nat → State) (checkModel : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat) (original : State)
    (sameTrial : ∀ state index, (trial state index).value = trialModel state index)
    (sameCheck : ∀ state, (check state).value = checkModel state)
    (model : List Nat → State → Option (Nat × State))
    (emptyModel : ∀ state, model [] state = none)
    (consModel : ∀ index rest baseline, model (index :: rest) baseline =
      if checkModel (trialModel baseline index) then some (index, trialModel baseline index)
      else model rest (restore original (trialModel baseline index)))
    (indices : List Nat) (baseline : State) :
    (scan trial check restore edits original indices baseline).value.result = model indices baseline := by
  induction indices generalizing baseline with
  | nil => exact (emptyModel baseline).symm
  | cons index rest ih =>
      simp only [scan, sameTrial, sameCheck, consModel]
      split
      · rfl
      · exact ih _

theorem select_source_result (trial : State → Nat → Report State) (check : State → Report Bool)
    (trialModel : State → Nat → State) (checkModel : State → Bool)
    (restore : State → State → State) (edits : Nat → Nat)
    (sameTrial : ∀ state index, (trial state index).value = trialModel state index)
    (sameCheck : ∀ state, (check state).value = checkModel state)
    (indices : List Nat) (block : State) (model : List Nat → State → Option (Nat × State))
    (emptyModel : ∀ state, model [] state = none)
    (consModel : ∀ index rest baseline, model (index :: rest) baseline =
      if checkModel (trialModel baseline index) then some (index, trialModel baseline index)
      else model rest (restore block (trialModel baseline index))) :
    (select trial check restore edits indices block).value.result =
      if checkModel block then some (0, block) else model indices block := by
  simp only [select, sameCheck]
  split
  · rfl
  · exact scan_source_result _ _ _ _ _ _ _ sameTrial sameCheck model emptyModel consModel _ _

theorem select_uniform_62_73 (trial : State → Nat → Report State) (check : State → Report Bool)
    (restore : State → State → State) (edits : Nat → Nat)
    (trialBound : ∀ state index, price 1 1 (trial state index) ≤ 62)
    (checkBound : ∀ state, price 1 1 (check state) ≤ 73)
    (indices : List Nat) (block : State) :
    price 1 1 (select trial check restore edits indices block) ≤ 73 + 135 * indices.length :=
  select_uniform_work _ _ _ _ 62 73 trialBound checkBound _ _

end Cryptopals.MD4SelectorAccounting55
