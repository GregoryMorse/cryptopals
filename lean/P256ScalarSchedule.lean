import P256ScalarProgram
import P256ScalarRaw

set_option autoImplicit false
set_option maxRecDepth 4096

/-! The extracted ten calls really compute the DAG, starting with only p
known. All initial t0/t1 contents are irrelevant and all source reads succeed. -/
namespace Cryptopals.P256ScalarSchedule

open P256ScalarAlgebra P256ScalarMachine

theorem complete_schedule {V : Type*} (ops : Ops V) (point : V) (magnitude sign zeroFlag : Nat)
    (state : State V) (known : state.registers 0 = some point) :
    ∃ next, run ops magnitude sign zeroFlag P256ScalarProgram.program state = some next ∧
      next.registers 0 = some (calculate ops point magnitude sign zeroFlag).output ∧
      next.registers 1 = some (calculate ops point magnitude sign zeroFlag).signed ∧
      next.registers 2 = some (calculate ops point magnitude sign zeroFlag).kept := by
  simp [P256ScalarProgram.program, run, execute, put, known, P256ScalarMachine.control, calculate]

theorem initial_schedule {V : Type*} (ops : Ops V) (magnitude sign zeroFlag : Nat) (state : State V) :
    ∃ next, run ops magnitude sign zeroFlag P256ScalarProgram.initialProgram state = some next ∧
      next.registers 0 = some (ops.select magnitude) := by
  simp [P256ScalarProgram.initialProgram, run, execute, put]

theorem every_prefix {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (point : V) (within : P point)
    (magnitude sign zeroFlag count : Nat) :
    ∃ state, run ops magnitude sign zeroFlag (P256ScalarProgram.program.take count) (initial point) = some state ∧ Bounded P state := by
  obtain ⟨lastState, done, _⟩ := complete_schedule ops point magnitude sign zeroFlag (initial point) (by simp [initial])
  have split := run_append ops magnitude sign zeroFlag (P256ScalarProgram.program.take count)
    (P256ScalarProgram.program.drop count) (initial point)
  rw [List.take_append_drop, done] at split
  cases prefixResult : run ops magnitude sign zeroFlag (P256ScalarProgram.program.take count) (initial point) with
  | none => simp [prefixResult] at split
  | some state => exact ⟨state, rfl, run_bound P ops laws magnitude sign zeroFlag _ _ state (initial_bound P point within) prefixResult⟩

theorem raw_source_step (table : Nat → Nat) (tableBound : ∀ i, table i < P256CarryLimb.radix)
    (point : P256PointAlgebra.Point P256CarryLimb.Words) (within : P256TableRaw.WordBound point)
    (magnitude sign zeroFlag count : Nat) :
    ∃ state, run (P256ScalarRaw.words table) magnitude sign zeroFlag (P256ScalarProgram.program.take count) (initial point) = some state ∧
      Bounded P256TableRaw.WordBound state :=
  every_prefix P256TableRaw.WordBound _ (P256ScalarRaw.operations_closed table tableBound) point within magnitude sign zeroFlag count

end Cryptopals.P256ScalarSchedule
