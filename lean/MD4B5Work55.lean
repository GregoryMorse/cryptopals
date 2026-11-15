import MD4B5BranchWork55
import MD4OptionTripleWork55
import MD4C5Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! The actual B5 branch order and complete preparation through B5. -/
namespace Cryptopals.MD4B5Work55

abbrev Block := Vector (BitVec 32) 16
abbrev Report := MD4StepWork55.Report (Option Block)

private theorem source_three {A : Type} (a b c : A → Option A) (initial : A) :
    (a initial).bind (fun next => (b next).bind c) = MD4OptionTripleWork55.source a b c initial := by
  rfl

private opaque stage28 (block : Block) :
    {report : Report // report.value = MD4HostB5Replay55.host28 block ∧
      report.forward ≤ 190 ∧ report.inverse ≤ 0} :=
  ⟨MD4B5BranchWork55.run28 block, MD4B5BranchWork55.result28 block,
    MD4B5BranchWork55.forward28 block, MD4B5BranchWork55.inverse28 block⟩

private opaque stage29 (block : Block) :
    {report : Report // report.value = MD4HostB5Replay55.host29 block ∧
      report.forward ≤ 179 ∧ report.inverse ≤ 0} :=
  ⟨MD4B5BranchWork55.run29 block, MD4B5BranchWork55.result29 block,
    MD4B5BranchWork55.forward29 block, MD4B5BranchWork55.inverse29 block⟩

private opaque stage31 (block : Block) :
    {report : Report // report.value = MD4HostB5Replay55.host31 block ∧
      report.forward ≤ 171 ∧ report.inverse ≤ 0} :=
  ⟨MD4B5BranchWork55.run31 block, MD4B5BranchWork55.result31 block,
    MD4B5BranchWork55.forward31 block, MD4B5BranchWork55.inverse31 block⟩

attribute [local irreducible] MD4B5BranchWork55.run28 MD4B5BranchWork55.run29 MD4B5BranchWork55.run31
  MD4C5Work55.throughC5 MD4HostB5Replay55.host28 MD4HostB5Replay55.host29 MD4HostB5Replay55.host31
  MD4ModificationCore.firstRoundPrefix MD4SecondRound55.secondPrefix

def run (block : Block) : Report :=
  MD4OptionTripleWork55.run (fun value => (stage28 value).val)
    (fun value => (stage29 value).val) (fun value => (stage31 value).val) block

attribute [local irreducible] run

theorem result (block : Block) : (run block).value = MD4HostEarlyProgram55.b5 block := by
  unfold run MD4HostEarlyProgram55.b5
  conv_rhs => rw [source_three MD4HostB5Replay55.host28 MD4HostB5Replay55.host29 MD4HostB5Replay55.host31 block]
  apply MD4OptionTripleWork55.model_result
  · intro value; exact (stage28 value).property.1
  · intro value; exact (stage29 value).property.1
  · intro value; exact (stage31 value).property.1

theorem forward_bound (block : Block) : (run block).forward ≤ 540 := by
  unfold run
  exact MD4OptionTripleWork55.forward (fun value => (stage28 value).val)
    (fun value => (stage29 value).val) (fun value => (stage31 value).val) 190 179 171
    (fun value => (stage28 value).property.2.1) (fun value => (stage29 value).property.2.1)
    (fun value => (stage31 value).property.2.1) block

theorem inverse_bound (block : Block) : (run block).inverse ≤ 0 := by
  unfold run
  exact MD4OptionTripleWork55.inverse (fun value => (stage28 value).val)
    (fun value => (stage29 value).val) (fun value => (stage31 value).val) 0 0 0
    (fun value => (stage28 value).property.2.2) (fun value => (stage29 value).property.2.2)
    (fun value => (stage31 value).property.2.2) block

theorem unit_steps (block : Block) : (run block).forward + (run block).inverse ≤ 540 := by
  have forward := forward_bound block
  have inverse := inverse_bound block
  omega

private opaque preparedPrefix (initial : Block) :
    {report : Report // report.value =
      ((MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5) ∧
      report.forward ≤ 3282 ∧ report.inverse ≤ 70 ∧
      ∃ before, report.value = some before ∧ MD4B5GuardTransport55.allGuards before} :=
  ⟨MD4C5Work55.throughC5 initial, MD4C5Work55.through_result initial,
    MD4C5Work55.through_forward initial, MD4C5Work55.through_inverse initial, by
      obtain ⟨before, accepted, ready, _, _⟩ := MD4C5Work55.through_result_and_prices initial
      exact ⟨before, accepted, ready⟩⟩

def throughB5 (initial : Block) : Report := MD4OptionChainWork55.bind (preparedPrefix initial).val run

attribute [local irreducible] throughB5

theorem through_result (initial : Block) : (throughB5 initial).value =
    ((MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5).bind
      MD4HostEarlyProgram55.b5 := by
  unfold throughB5
  exact MD4OptionTripleWork55.bind_model_result (preparedPrefix initial).val run
    ((MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5)
    MD4HostEarlyProgram55.b5 (preparedPrefix initial).property.1 result

theorem through_forward (initial : Block) : (throughB5 initial).forward ≤ 3822 := by
  unfold throughB5
  exact MD4OptionChainWork55.bind_forward _ _ 3282 540 (preparedPrefix initial).property.2.1 forward_bound

theorem through_inverse (initial : Block) : (throughB5 initial).inverse ≤ 70 := by
  unfold throughB5
  exact MD4OptionChainWork55.bind_inverse _ _ 70 0 (preparedPrefix initial).property.2.2.1 inverse_bound

theorem through_unit_steps (initial : Block) : (throughB5 initial).forward + (throughB5 initial).inverse ≤ 3892 := by
  have forward := through_forward initial
  have inverse := through_inverse initial
  omega

theorem through_result_and_prices (initial : Block) :
    ∃ final, (throughB5 initial).value = some final ∧
      MD4B5Ordered55.b5Bit28Met final ∧ MD4B5Ordered55.b5Bit29Met final ∧ MD4B5Ordered55.b5Bit31Met final ∧
      (throughB5 initial).forward ≤ 3822 ∧ (throughB5 initial).inverse ≤ 70 := by
  obtain ⟨before, beforeResult, ready⟩ := (preparedPrefix initial).property.2.2.2
  obtain ⟨final, afterResult, t28, t29, t31, _⟩ := MD4B5Ordered55.ready_run_b5 before ready
  refine ⟨final, ?_, t28, t29, t31, through_forward initial, through_inverse initial⟩
  unfold throughB5
  exact MD4OptionTripleWork55.bind_accept (preparedPrefix initial).val run before final beforeResult
    ((result before).trans ((MD4HostEarlyProgram55.b5_eq_checked before).trans afterResult))

end Cryptopals.MD4B5Work55
