import MD4LateWork55
import MD4B5Work55
import MD4HostProgram55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! A proved complete price producer for the original preparation program.
Byte/bit/array/control costs remain separate from forward/inverse MD4 steps. -/
namespace Cryptopals.MD4PreparationWork55

abbrev Block := Vector (BitVec 32) 16
abbrev Report := MD4StepWork55.Report (Option Block)

private theorem source_program (initial : Block) : MD4HostProgram55.program initial =
    (((MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5).bind
      MD4HostEarlyProgram55.b5).map MD4ExecutableSource55.hostLate := by
  unfold MD4HostProgram55.program
  exact (MD4LateCompositionWork55.regroup_map (MD4HostEarlyProgram55.beforeC5 initial)
    MD4HostEarlyProgram55.c5 MD4HostEarlyProgram55.b5 MD4ExecutableSource55.hostLate).symm

private opaque preparedPrefix (initial : Block) :
    {report : Report // report.value =
      (((MD4HostEarlyProgram55.beforeC5 initial).bind MD4HostEarlyProgram55.c5).bind MD4HostEarlyProgram55.b5) ∧
      report.forward ≤ 3822 ∧ report.inverse ≤ 70 ∧ ∃ before, report.value = some before} :=
  ⟨MD4B5Work55.throughB5 initial, MD4B5Work55.through_result initial,
    MD4B5Work55.through_forward initial, MD4B5Work55.through_inverse initial, by
      obtain ⟨before, accepted, _, _, _, _, _⟩ := MD4B5Work55.through_result_and_prices initial
      exact ⟨before, accepted⟩⟩

def run (initial : Block) : Report := MD4OptionWork55.map (preparedPrefix initial).val MD4LateWork55.run

attribute [local irreducible] run

theorem result (initial : Block) : (run initial).value = MD4HostProgram55.program initial := by
  unfold run
  conv_rhs => rw [source_program initial]
  exact MD4OptionWork55.map_result (preparedPrefix initial).val MD4LateWork55.run _
    MD4ExecutableSource55.hostLate (preparedPrefix initial).property.1 MD4LateWork55.result

theorem executable_result (initial : Block) :
    (run initial).value = MD4ExecutableSource55.sourceProgram initial :=
  (result initial).trans (MD4HostProgram55.program_eq_source initial)

theorem forward_bound (initial : Block) : (run initial).forward ≤ 4352 := by
  unfold run
  exact MD4OptionWork55.map_forward _ _ 3822 530 (preparedPrefix initial).property.2.1 MD4LateWork55.forward_bound

theorem inverse_bound (initial : Block) : (run initial).inverse ≤ 88 := by
  unfold run
  exact MD4OptionWork55.map_inverse _ _ 70 18 (preparedPrefix initial).property.2.2.1 MD4LateWork55.inverse_bound

theorem unit_steps (initial : Block) : (run initial).forward + (run initial).inverse ≤ 4440 := by
  have forward := forward_bound initial
  have inverse := inverse_bound initial
  omega

theorem weighted_price (initial : Block) (forwardPrice inversePrice : Nat) :
    MD4StepWork55.price forwardPrice inversePrice (run initial) ≤
      forwardPrice * 4352 + inversePrice * 88 := by
  unfold MD4StepWork55.price
  exact Nat.add_le_add (Nat.mul_le_mul_left forwardPrice (forward_bound initial))
    (Nat.mul_le_mul_left inversePrice (inverse_bound initial))

theorem result_and_prices (initial : Block) :
    ∃ final, (run initial).value = some final ∧ MD4HostProgram55.program initial = some final ∧
      (run initial).forward ≤ 4352 ∧ (run initial).inverse ≤ 88 := by
  obtain ⟨before, accepted⟩ := (preparedPrefix initial).property.2.2.2
  have ran : (run initial).value = some (MD4LateWork55.run before).value := by
    unfold run
    exact MD4LateCompositionWork55.map_accept (preparedPrefix initial).val MD4LateWork55.run before accepted
  exact ⟨(MD4LateWork55.run before).value, ran, (result initial).symm.trans ran,
    forward_bound initial, inverse_bound initial⟩

end Cryptopals.MD4PreparationWork55
