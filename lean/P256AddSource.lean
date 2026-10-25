import P256AddProgram
import P256AddAlgebra
import P256PointScheduleBounds

set_option autoImplicit false

/-! Every full-add dataflow step, including the original input slots and
overwritten u2/s2 slots. Complete success is derived with unknown banks. -/
namespace Cryptopals.P256AddSource

open P256PointAlgebra P256PointSchedule

def initial {V : Type*} (zero : V) (left right : Point V) : State V :=
  ⟨none, none, fun i => if i = 0 then left.x else if i = 1 then left.y else if i = 2 then left.z else
    if i = 3 then right.x else if i = 4 then right.y else if i = 5 then right.z else zero, fun _ => none⟩

def frameResult {V : Type*} (state : State V) : Point V := ⟨state.frame 6, state.frame 7, state.frame 8⟩

set_option maxRecDepth 4096 in
theorem complete_schedule {V : Type*} (ops : Ops V) (zero : V) (left right : Point V) :
    (run ops P256AddProgram.program (initial zero left right)).map frameResult =
      some (P256AddAlgebra.result (P256AddAlgebra.calculate ops left right)) := by rfl

theorem complete_succeeds {V : Type*} (ops : Ops V) (zero : V) (left right : Point V) :
    ∃ state, run ops P256AddProgram.program (initial zero left right) = some state ∧
      frameResult state = P256AddAlgebra.result (P256AddAlgebra.calculate ops left right) := by
  have done := complete_schedule ops zero left right
  cases execution : run ops P256AddProgram.program (initial zero left right) with
  | none => rw [execution] at done; cases done
  | some state =>
      rw [execution] at done
      exact ⟨state, rfl, Option.some.inj done⟩

theorem initial_bound {V : Type*} (P : V → Prop) (zero : V) (left right : Point V)
    (zeroBound : P zero) (leftBound : P left.x ∧ P left.y ∧ P left.z) (rightBound : P right.x ∧ P right.y ∧ P right.z) :
    P256PointScheduleBounds.Bounded P (initial zero left right) := by
  refine ⟨P256PointScheduleBounds.none_bound P, P256PointScheduleBounds.none_bound P, ?_, fun _ => P256PointScheduleBounds.none_bound P⟩
  intro i
  dsimp only [initial]
  split_ifs <;> first | exact leftBound.1 | exact leftBound.2.1 | exact leftBound.2.2 |
    exact rightBound.1 | exact rightBound.2.1 | exact rightBound.2.2 | exact zeroBound

theorem every_prefix {V : Type*} (P : V → Prop) (ops : Ops V)
    (laws : OpRel (fun a b => a = b ∧ P a) ops ops) (zero : V) (left right : Point V)
    (zeroBound : P zero) (leftBound : P left.x ∧ P left.y ∧ P left.z) (rightBound : P right.x ∧ P right.y ∧ P right.z) (count : Nat) :
    ∃ state, run ops (P256AddProgram.program.take count) (initial zero left right) = some state ∧
      P256PointScheduleBounds.Bounded P state := by
  obtain ⟨finalState, done, _⟩ := complete_succeeds ops zero left right
  exact P256PointScheduleBounds.every_prefix_bound P ops laws _ _ finalState
    (initial_bound P zero left right zeroBound leftBound rightBound) done count

end Cryptopals.P256AddSource
