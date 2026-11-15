import MD4D5HighWork55
import MD4OptionWork55
import MD4HostEarlyProgram55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Complete source-shaped initial preparation through every d5 branch.
The following c5/b5/late correction prices remain separate obligations. -/
namespace Cryptopals.MD4BeforeC5Work55

abbrev Block := Vector (BitVec 32) 16
abbrev Report := MD4StepWork55.Report (Option Block)

def afterA5 (block : Block) : Report :=
  MD4OptionWork55.map (MD4D5Bit18Work55.run block) MD4D5HighWork55.run

attribute [local irreducible] afterA5 MD4HostD5Replay55.hostBit18 MD4D5HighLoop55.runHighD5

theorem after_a5_result (block : Block) :
    (afterA5 block).value = (MD4HostD5Replay55.hostBit18 block).map MD4D5HighLoop55.runHighD5 := by
  unfold afterA5
  exact MD4OptionWork55.map_result _ _ _ _ (MD4D5Bit18Work55.result block) MD4D5HighWork55.result

theorem after_a5_forward (block : Block) : (afterA5 block).forward ≤ 602 := by
  unfold afterA5
  exact MD4OptionWork55.map_forward _ _ 218 384 (MD4D5Bit18Work55.forward_bound block)
    MD4D5HighWork55.forward_bound

theorem after_a5_inverse (block : Block) : (afterA5 block).inverse ≤ 16 := by
  unfold afterA5
  exact MD4OptionWork55.map_inverse _ _ 0 16 (MD4D5Bit18Work55.inverse_bound block)
    MD4D5HighWork55.inverse_bound

def run (initial : Block) : Report := MD4StepWork55.bind (MD4A5Work55.throughA5 initial) afterA5

attribute [local irreducible] run MD4A5FullLoop55.runA5 MD4FirstMiddleTail55.firstRoundSource
  MD4HostEarlyProgram55.beforeC5

theorem result (initial : Block) : (run initial).value = MD4HostEarlyProgram55.beforeC5 initial := by
  unfold run MD4HostEarlyProgram55.beforeC5
  exact MD4StepLoops55.bind_result _ _ _ _ (MD4A5Work55.through_a5_result initial) after_a5_result

theorem forward_bound (initial : Block) : (run initial).forward ≤ 1632 := by
  unfold run
  exact MD4StepLoops55.bind_forward_bound _ _ 1030 602 (MD4A5Work55.through_a5_forward initial) after_a5_forward

theorem inverse_bound (initial : Block) : (run initial).inverse ≤ 60 := by
  unfold run
  exact MD4StepLoops55.bind_inverse_bound _ _ 44 16 (MD4A5Work55.through_a5_inverse initial) after_a5_inverse

theorem unit_steps (initial : Block) : (run initial).forward + (run initial).inverse ≤ 1692 := by
  have forwards := forward_bound initial
  have inverses := inverse_bound initial
  omega

theorem result_and_prices (initial : Block) :
    (∃ prepared, (run initial).value = some prepared) ∧
      (run initial).forward ≤ 1632 ∧ (run initial).inverse ≤ 60 := by
  constructor
  · exact ⟨MD4C6ShieldSource55.beforeC5Source initial,
      (result initial).trans (MD4HostEarlyProgram55.before_c5_eq_source initial)⟩
  · exact ⟨forward_bound initial, inverse_bound initial⟩

end Cryptopals.MD4BeforeC5Work55
