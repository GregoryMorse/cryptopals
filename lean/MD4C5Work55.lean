import MD4C5LowWork55
import MD4C5M8Work55
import MD4C5M14Work55
import MD4OptionChainWork55
import MD4BeforeC5Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! The six actual C5 branches in source order, retaining failed-prefix work. -/
namespace Cryptopals.MD4C5Work55

abbrev Block := Vector (BitVec 32) 16
abbrev Report := MD4StepWork55.Report (Option Block)

private theorem source_six {A : Type} (a b c d e f : A → Option A) (initial : A) :
    MD4HostEarlyProgram55.chain [a,b,c,d,e,f] initial =
      MD4OptionChainWork55.sixSource a b c d e f initial := by
  rfl


private opaque stage25 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host25 block ∧
      report.forward ≤ 240 ∧ report.inverse ≤ 1} :=
  ⟨MD4C5LowWork55.run block 9 25, MD4C5LowWork55.result25 block, MD4C5LowWork55.forward_bound block 9 25, MD4C5LowWork55.inverse_bound block 9 25⟩

private opaque stage26 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host26 block ∧
      report.forward ≤ 240 ∧ report.inverse ≤ 1} :=
  ⟨MD4C5LowWork55.run block 10 26, MD4C5LowWork55.result26 block, MD4C5LowWork55.forward_bound block 10 26, MD4C5LowWork55.inverse_bound block 10 26⟩

private opaque stage28 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host28 block ∧
      report.forward ≤ 295 ∧ report.inverse ≤ 0} :=
  ⟨MD4C5M14Work55.run28 block, MD4C5M14Work55.result28 block, MD4C5M14Work55.forward28 block, MD4C5M14Work55.inverse28 block⟩

private opaque stage29 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host29 block ∧
      report.forward ≤ 351 ∧ report.inverse ≤ 4} :=
  ⟨MD4C5M8Work55.run29 block, MD4C5M8Work55.result29 block, MD4C5M8Work55.forward29 block, MD4C5M8Work55.inverse29 block⟩

private opaque stage30 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host30 block ∧
      report.forward ≤ 315 ∧ report.inverse ≤ 4} :=
  ⟨MD4C5M8Work55.run30 block, MD4C5M8Work55.result30 block, MD4C5M8Work55.forward30 block, MD4C5M8Work55.inverse30 block⟩

private opaque stage31 (block : Block) :
    {report : Report // report.value = MD4HostC5Replay55.host31 block ∧
      report.forward ≤ 209 ∧ report.inverse ≤ 0} :=
  ⟨MD4C5M14Work55.run31 block, MD4C5M14Work55.result31 block, MD4C5M14Work55.forward31 block, MD4C5M14Work55.inverse31 block⟩

attribute [local irreducible]
  MD4C5LowWork55.run MD4C5M8Work55.run29 MD4C5M8Work55.run30
  MD4C5M14Work55.run28 MD4C5M14Work55.run31 MD4BeforeC5Work55.run
  MD4ModificationCore.firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.host25 MD4HostC5Replay55.host26 MD4HostC5Replay55.host28
  MD4HostC5Replay55.host29 MD4HostC5Replay55.host30 MD4HostC5Replay55.host31

def run (block : Block) : Report :=
  MD4OptionChainWork55.six (fun value => (stage25 value).val)
    (fun value => (stage26 value).val) (fun value => (stage28 value).val)
    (fun value => (stage29 value).val) (fun value => (stage30 value).val)
    (fun value => (stage31 value).val) block

attribute [local irreducible] run

theorem result (block : Block) : (run block).value = MD4HostEarlyProgram55.c5 block := by
  unfold run MD4HostEarlyProgram55.c5
  conv_rhs => rw [source_six]
  apply MD4OptionChainWork55.six_model_result
  · intro value; exact (stage25 value).property.1
  · intro value; exact (stage26 value).property.1
  · intro value; exact (stage28 value).property.1
  · intro value; exact (stage29 value).property.1
  · intro value; exact (stage30 value).property.1
  · intro value; exact (stage31 value).property.1

theorem forward_bound (block : Block) : (run block).forward ≤ 1650 := by
  unfold run
  exact MD4OptionChainWork55.six_forward
    (fun value => (stage25 value).val)
    (fun value => (stage26 value).val)
    (fun value => (stage28 value).val)
    (fun value => (stage29 value).val)
    (fun value => (stage30 value).val)
    (fun value => (stage31 value).val)
    240 240 295 351 315 209
    (fun value => (stage25 value).property.2.1)
    (fun value => (stage26 value).property.2.1)
    (fun value => (stage28 value).property.2.1)
    (fun value => (stage29 value).property.2.1)
    (fun value => (stage30 value).property.2.1)
    (fun value => (stage31 value).property.2.1)
    block

theorem inverse_bound (block : Block) : (run block).inverse ≤ 10 := by
  unfold run
  exact MD4OptionChainWork55.six_inverse
    (fun value => (stage25 value).val)
    (fun value => (stage26 value).val)
    (fun value => (stage28 value).val)
    (fun value => (stage29 value).val)
    (fun value => (stage30 value).val)
    (fun value => (stage31 value).val)
    1 1 0 4 4 0
    (fun value => (stage25 value).property.2.2)
    (fun value => (stage26 value).property.2.2)
    (fun value => (stage28 value).property.2.2)
    (fun value => (stage29 value).property.2.2)
    (fun value => (stage30 value).property.2.2)
    (fun value => (stage31 value).property.2.2)
    block

theorem unit_steps (block : Block) : (run block).forward + (run block).inverse ≤ 1660 := by
  have forward := forward_bound block
  have inverse := inverse_bound block
  omega

def throughC5 (initial : Block) : Report :=
  MD4OptionChainWork55.bind (MD4BeforeC5Work55.run initial) run

attribute [local irreducible] throughC5

theorem through_result (initial : Block) : (throughC5 initial).value =
    (MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5 := by
  simp only [throughC5, MD4OptionChainWork55.bind_result, MD4BeforeC5Work55.result, result]

theorem through_forward (initial : Block) : (throughC5 initial).forward ≤ 3282 := by
  unfold throughC5
  exact MD4OptionChainWork55.bind_forward _ _ 1632 1650
    (MD4BeforeC5Work55.forward_bound initial) forward_bound

theorem through_inverse (initial : Block) : (throughC5 initial).inverse ≤ 70 := by
  unfold throughC5
  exact MD4OptionChainWork55.bind_inverse _ _ 60 10
    (MD4BeforeC5Work55.inverse_bound initial) inverse_bound

theorem through_unit_steps (initial : Block) :
    (throughC5 initial).forward + (throughC5 initial).inverse ≤ 3352 := by
  have forward := through_forward initial
  have inverse := through_inverse initial
  omega

theorem through_result_and_prices (initial : Block) :
    ∃ final, (throughC5 initial).value = some final ∧
      MD4B5GuardTransport55.allGuards final ∧
      (throughC5 initial).forward ≤ 3282 ∧ (throughC5 initial).inverse ≤ 70 := by
  obtain ⟨final, ready, _, _, _, _, _, _, _, _, _, stages⟩ :=
    MD4C6ShieldSource55.source_through_c5_next_shields initial
  refine ⟨final, ?_, ready, through_forward initial, through_inverse initial⟩
  rw [through_result, MD4HostEarlyProgram55.before_c5_eq_source, Option.bind_some,
    MD4HostEarlyProgram55.c5_of_stages _ _ stages]

end Cryptopals.MD4C5Work55
