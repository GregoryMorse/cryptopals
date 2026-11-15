import MD4TrialStepWork55
import MD4SelectorAccounting55
import MD4SearchWork55

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.MD4SelectorStepWork55

open MD4StepWork55
abbrev Block := Vector (BitVec 32) 16
abbrev Selection := MD4FiniteWork55.Selection Block

private opaque trial (block : Block) (index : Nat) :
    {report : Report Block // report.value = MD4NaitoSearch55.trial block index ∧
      price 1 1 report ≤ 43 + (MD4NaitoSearch55.selectedInputBits index).length} :=
  ⟨MD4TrialStepWork55.trial block index, MD4TrialStepWork55.trial_result _ _,
    Nat.le_of_eq (MD4TrialStepWork55.trial_unit_price _ _)⟩

private opaque tail (block : Block) :
    {report : Report Bool // report.value = MD4NaitoSearch55.tailAccepted block ∧ price 1 1 report ≤ 73} :=
  ⟨MD4TrialStepWork55.tail block, MD4TrialStepWork55.tail_result _, MD4TrialStepWork55.tail_unit_price _⟩

private abbrev editCount (index : Nat) : Nat := (MD4NaitoSearch55.selectedInputBits index).length

private def implementation (block : Block) : Report Selection :=
  MD4SelectorAccounting55.select (fun state index => (trial state index).val) (fun state => (tail state).val)
    MD4HostSelector55.restore editCount MD4NaitoSearch55.searchIndices block

private theorem implementation_result (block : Block) :
    (implementation block).value.result = MD4HostSelector55.hostSelection block := by
  unfold MD4HostSelector55.hostSelection
  exact MD4SelectorAccounting55.select_source_result
    (fun state index => (trial state index).val) (fun state => (tail state).val)
    MD4NaitoSearch55.trial MD4NaitoSearch55.tailAccepted MD4HostSelector55.restore editCount
    (fun state index => (trial state index).property.1) (fun state => (tail state).property.1)
    MD4NaitoSearch55.searchIndices block (MD4HostSelector55.hostScan block)
    (fun _ => rfl) (fun _ _ _ => rfl)

private theorem trial_bound (block : Block) (index : Nat) : price 1 1 (trial block index).val ≤ 62 :=
  Nat.le_trans (trial block index).property.2
    (Nat.add_le_add_left (MD4SearchWork55.selected_input_count index) 43)

private theorem implementation_price (block : Block) :
    price 1 1 (implementation block) ≤ 73 + 135 * (2 ^ 19 - 1) :=
  Nat.le_trans
    (MD4SelectorAccounting55.select_uniform_62_73
      (fun state index => (trial state index).val) (fun state => (tail state).val)
      MD4HostSelector55.restore editCount trial_bound (fun state => (tail state).property.2)
      MD4NaitoSearch55.searchIndices block)
    (Nat.le_of_eq (congrArg (fun count : Nat => 73 + 135 * count) MD4NaitoSearch55.search_index_count))

private opaque checked (block : Block) :
    {report : Report Selection // report.value.result = MD4HostSelector55.hostSelection block ∧
      price 1 1 report ≤ 73 + 135 * (2 ^ 19 - 1)} :=
  ⟨implementation block, implementation_result block, implementation_price block⟩

def run (block : Block) : Report Selection := (checked block).val

theorem result (block : Block) : (run block).value.result = MD4HostSelector55.hostSelection block :=
  (checked block).property.1

theorem unit_price (block : Block) : price 1 1 (run block) ≤ 73 + 135 * (2 ^ 19 - 1) :=
  (checked block).property.2

end Cryptopals.MD4SelectorStepWork55
