import MD4StepWork55
import MD4FiniteWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4MeasuredAttempt55

open MD4StepWork55
variable {Block Bytes : Type}

/-- Convert the selector's counted metadata without discarding its work. -/
def project (report : Report (MD4FiniteWork55.Selection Block)) : Report (Option (Nat × Block)) :=
  ⟨report.value.result, report.forward, report.inverse⟩

theorem project_result (report : Report (MD4FiniteWork55.Selection Block)) :
    (project report).value = report.value.result := rfl

theorem project_price (report : Report (MD4FiniteWork55.Selection Block)) :
    price 1 1 (project report) = price 1 1 report := rfl

def raw (prepared : Report (Option Block)) (select : Block → Report (Option (Nat × Block)))
    (encode : Block → Bytes) : MD4FiniteWork55.Report Bytes :=
  match prepared.value with
  | none => ⟨none, price 1 1 prepared⟩
  | some block =>
      let chosen := select block
      ⟨chosen.value.map (fun result => (result.1, encode result.2)), price 1 1 prepared + price 1 1 chosen⟩

theorem raw_result (prepared : Report (Option Block)) (select : Block → Report (Option (Nat × Block)))
    (encode : Block → Bytes) (preparedModel : Option Block) (selectModel : Block → Option (Nat × Block))
    (samePrepared : prepared.value = preparedModel) (sameSelect : ∀ block, (select block).value = selectModel block) :
    (raw prepared select encode).result =
      (preparedModel.bind selectModel).map (fun result => (result.1, encode result.2)) := by
  rw [← samePrepared]
  cases observed : prepared.value with
  | none => simp only [raw, observed, Option.bind_none, Option.map_none]
  | some block => simp only [raw, observed, sameSelect, Option.bind_some]

theorem raw_work (prepared : Report (Option Block)) (select : Block → Report (Option (Nat × Block)))
    (encode : Block → Bytes) (preparation selection : Nat)
    (preparationBound : price 1 1 prepared ≤ preparation)
    (selectionBound : ∀ block, price 1 1 (select block) ≤ selection) :
    (raw prepared select encode).work ≤ preparation + selection := by
  unfold raw
  cases observed : prepared.value with
  | none => exact Nat.le_trans preparationBound (Nat.le_add_right _ _)
  | some block => exact Nat.add_le_add preparationBound (selectionBound block)

def verify (check : Bytes → Report Bool) (before : MD4FiniteWork55.Report Bytes) : MD4FiniteWork55.Report Bytes :=
  match before.result with
  | none => before
  | some result =>
      let checked := check result.2
      ⟨if checked.value then some result else none, before.work + price 1 1 checked⟩

theorem verify_result (check : Bytes → Report Bool) (before : MD4FiniteWork55.Report Bytes)
    (model : Bytes → Bool) (same : ∀ value, (check value).value = model value) :
    (verify check before).result = before.result.bind (fun result => if model result.2 then some result else none) := by
  unfold verify
  cases observed : before.result with
  | none => exact observed
  | some result => simp only [same, Option.bind_some]

theorem verify_work (check : Bytes → Report Bool) (before : MD4FiniteWork55.Report Bytes)
    (verification : Nat) (bounded : ∀ value, price 1 1 (check value) ≤ verification) :
    (verify check before).work ≤ before.work + verification := by
  unfold verify
  cases observed : before.result with
  | none => exact Nat.le_add_right _ _
  | some result => exact Nat.add_le_add_left (bounded result.2) _

end Cryptopals.MD4MeasuredAttempt55
