import P256DoubleProgram

set_option autoImplicit false

/-! The complete 48-step source schedule computes the nineteen-node
arithmetic program. Both initially unknown register banks are handled by
the source itself; every frame load and call operand is supplied. -/
namespace Cryptopals.P256DoubleSource

open P256PointAlgebra P256PointSchedule

set_option maxRecDepth 4096 in
theorem complete_schedule {V : Type*} (ops : Ops V) (zero : V) (input : Point V) :
    (run ops P256DoubleProgram.program (initial zero input)).bind output =
      some (result (calculate ops input)) := by
  rfl

theorem complete_schedule_succeeds {V : Type*} (ops : Ops V) (zero : V) (input : Point V) :
    ∃ finalState, run ops P256DoubleProgram.program (initial zero input) = some finalState ∧
      output finalState = some (result (calculate ops input)) := by
  have finished := complete_schedule ops zero input
  cases execution : run ops P256DoubleProgram.program (initial zero input) with
  | none => rw [execution] at finished; cases finished
  | some finalState =>
      rw [execution] at finished
      exact ⟨finalState, rfl, finished⟩

end Cryptopals.P256DoubleSource
