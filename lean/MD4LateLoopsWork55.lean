import MD4LateBranchWork55
import MD4LateCompositionWork55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! The three A6 bits and two low-C6 bits in actual source order. -/
namespace Cryptopals.MD4LateLoopsWork55

abbrev Block := Vector (BitVec 32) 16
abbrev Index := BitVec 5 × Bool
abbrev Report := MD4StepWork55.Report Block

private opaque a6Stage (block : Block) (index : Index) :
    {report : Report // report.value = MD4A6Ordered55.hostA6Step block index.1 index.2 ∧
      report.forward ≤ 46 ∧ report.inverse ≤ 3} :=
  ⟨MD4LateBranchWork55.a6Step block index.1 index.2,
    MD4LateBranchWork55.a6_result block index.1 index.2,
    MD4LateBranchWork55.a6_forward block index.1 index.2,
    MD4LateBranchWork55.a6_inverse block index.1 index.2⟩

private opaque c6Stage (block : Block) (index : Index) :
    {report : Report // report.value = MD4C6Ordered55.hostC6LowStep block index.1 index.2 ∧
      report.forward ≤ 126 ∧ report.inverse ≤ 3} :=
  ⟨MD4LateBranchWork55.c6Step block index.1 index.2,
    MD4LateBranchWork55.c6_result block index.1 index.2,
    MD4LateBranchWork55.c6_forward block index.1 index.2,
    MD4LateBranchWork55.c6_inverse block index.1 index.2⟩

attribute [local irreducible] MD4A6Ordered55.hostA6Step MD4C6Ordered55.hostC6LowStep
  MD4LateBranchWork55.a6Step MD4LateBranchWork55.c6Step

def a6Indices : List Index := [(25, true), (26, false), (28, true)]

def c6Indices : List Index := [(28, true), (29, false)]

def a6Run (block : Block) : Report :=
  MD4StepLoops55.fold (fun state index => (a6Stage state index).val) block a6Indices

def c6Run (block : Block) : Report :=
  MD4StepLoops55.fold (fun state index => (c6Stage state index).val) block c6Indices

attribute [local irreducible] a6Run c6Run

theorem a6_result (block : Block) : (a6Run block).value = MD4A6Ordered55.hostA6Run block := by
  unfold a6Run MD4A6Ordered55.hostA6Run
  rw [MD4StepLoops55.fold_result (fun state index => (a6Stage state index).val)
    (fun state index => MD4A6Ordered55.hostA6Step state index.1 index.2)
    (fun state index => (a6Stage state index).property.1)]
  unfold a6Indices
  conv_lhs => rw [MD4LateCompositionWork55.fold_three]
  rfl

theorem a6_forward (block : Block) : (a6Run block).forward ≤ 138 := by
  unfold a6Run
  exact MD4StepLoops55.fold_forward (fun state index => (a6Stage state index).val)
    (fun _ => 46) (fun state index => (a6Stage state index).property.2.1) block a6Indices

theorem a6_inverse (block : Block) : (a6Run block).inverse ≤ 9 := by
  unfold a6Run
  exact MD4StepLoops55.fold_inverse (fun state index => (a6Stage state index).val)
    (fun _ => 3) (fun state index => (a6Stage state index).property.2.2) block a6Indices

theorem c6_result (block : Block) : (c6Run block).value = MD4C6Ordered55.hostC6LowRun block := by
  unfold c6Run MD4C6Ordered55.hostC6LowRun
  rw [MD4StepLoops55.fold_result (fun state index => (c6Stage state index).val)
    (fun state index => MD4C6Ordered55.hostC6LowStep state index.1 index.2)
    (fun state index => (c6Stage state index).property.1)]
  unfold c6Indices
  conv_lhs => rw [MD4LateCompositionWork55.fold_two]
  rfl

theorem c6_forward (block : Block) : (c6Run block).forward ≤ 252 := by
  unfold c6Run
  exact MD4StepLoops55.fold_forward (fun state index => (c6Stage state index).val)
    (fun _ => 126) (fun state index => (c6Stage state index).property.2.1) block c6Indices

theorem c6_inverse (block : Block) : (c6Run block).inverse ≤ 6 := by
  unfold c6Run
  exact MD4StepLoops55.fold_inverse (fun state index => (c6Stage state index).val)
    (fun _ => 3) (fun state index => (c6Stage state index).property.2.2) block c6Indices

end Cryptopals.MD4LateLoopsWork55
