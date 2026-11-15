import MD4LateLoopsWork55
import MD4ExecutableSource55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Complete source-shaped hostLate schedule, without artificial shield tests. -/
namespace Cryptopals.MD4LateWork55

abbrev Block := Vector (BitVec 32) 16
abbrev Report := MD4StepWork55.Report Block

private theorem source_late (block : Block) : MD4ExecutableSource55.hostLate block =
    MD4LateCompositionWork55.source MD4A6Ordered55.hostA6Run MD4D6Ordered55.hostD6Step
      MD4C6Ordered55.hostC6LowRun MD4C6HighOrdered55.hostC6HighStep block := by
  rfl

private opaque a6Stage (block : Block) :
    {report : Report // report.value = MD4A6Ordered55.hostA6Run block ∧
      report.forward ≤ 138 ∧ report.inverse ≤ 9} :=
  ⟨MD4LateLoopsWork55.a6Run block, MD4LateLoopsWork55.a6_result block,
    MD4LateLoopsWork55.a6_forward block, MD4LateLoopsWork55.a6_inverse block⟩

private opaque d6Stage (block : Block) :
    {report : Report // report.value = MD4D6Ordered55.hostD6Step block ∧
      report.forward ≤ 95 ∧ report.inverse ≤ 3} :=
  ⟨MD4LateBranchWork55.d6Step block, MD4LateBranchWork55.d6_result block,
    MD4LateBranchWork55.d6_forward block, MD4LateBranchWork55.d6_inverse block⟩

private opaque lowStage (block : Block) :
    {report : Report // report.value = MD4C6Ordered55.hostC6LowRun block ∧
      report.forward ≤ 252 ∧ report.inverse ≤ 6} :=
  ⟨MD4LateLoopsWork55.c6Run block, MD4LateLoopsWork55.c6_result block,
    MD4LateLoopsWork55.c6_forward block, MD4LateLoopsWork55.c6_inverse block⟩

private opaque highStage (block : Block) :
    {report : Report // report.value = MD4C6HighOrdered55.hostC6HighStep block ∧
      report.forward ≤ 45 ∧ report.inverse ≤ 0} :=
  ⟨MD4LateBranchWork55.highStep block, MD4LateBranchWork55.high_result block,
    MD4LateBranchWork55.high_forward block, MD4LateBranchWork55.high_inverse block⟩

def run (block : Block) : Report :=
  MD4LateCompositionWork55.four (fun value => (a6Stage value).val)
    (fun value => (d6Stage value).val) (fun value => (lowStage value).val)
    (fun value => (highStage value).val) block

attribute [local irreducible] run

theorem result (block : Block) : (run block).value = MD4ExecutableSource55.hostLate block := by
  unfold run
  conv_rhs => rw [source_late block]
  apply MD4LateCompositionWork55.four_result
  · intro value; exact (a6Stage value).property.1
  · intro value; exact (d6Stage value).property.1
  · intro value; exact (lowStage value).property.1
  · intro value; exact (highStage value).property.1

theorem forward_bound (block : Block) : (run block).forward ≤ 530 := by
  unfold run
  exact MD4LateCompositionWork55.four_forward (fun value => (a6Stage value).val)
    (fun value => (d6Stage value).val) (fun value => (lowStage value).val)
    (fun value => (highStage value).val) 138 95 252 45
    (fun value => (a6Stage value).property.2.1) (fun value => (d6Stage value).property.2.1)
    (fun value => (lowStage value).property.2.1) (fun value => (highStage value).property.2.1) block

theorem inverse_bound (block : Block) : (run block).inverse ≤ 18 := by
  unfold run
  exact MD4LateCompositionWork55.four_inverse (fun value => (a6Stage value).val)
    (fun value => (d6Stage value).val) (fun value => (lowStage value).val)
    (fun value => (highStage value).val) 9 3 6 0
    (fun value => (a6Stage value).property.2.2) (fun value => (d6Stage value).property.2.2)
    (fun value => (lowStage value).property.2.2) (fun value => (highStage value).property.2.2) block

theorem unit_steps (block : Block) : (run block).forward + (run block).inverse ≤ 548 := by
  have forward := forward_bound block
  have inverse := inverse_bound block
  omega

end Cryptopals.MD4LateWork55
