import P256MixedProgram
import P256MixedAlgebra
import P256PointScheduleBounds

set_option autoImplicit false

/-! Every mixed-add dataflow step, including the original input slots and
overwritten h/s2 slots. Complete success is derived with unknown banks. -/
namespace Cryptopals.P256MixedSource

open P256PointAlgebra P256PointSchedule

def initial {V : Type*} (zero : V) (left right : Point V) : State V :=
  ⟨none, none, fun i => if i = 0 then left.x else if i = 1 then left.y else if i = 2 then left.z else
    if i = 3 then right.x else if i = 4 then right.y else zero, fun _ => none⟩

def frameResult {V : Type*} (state : State V) : Point V := ⟨state.frame 5, state.frame 6, state.frame 7⟩

set_option maxRecDepth 4096 in
theorem complete_schedule {V : Type*} (ops : Ops V) (zero : V) (left right : Point V) :
    (P256MixedSchedule.run ops P256MixedProgram.program (initial zero left right)).map frameResult =
      some (P256MixedAlgebra.result (P256MixedAlgebra.calculate ops left right)) := by rfl

theorem complete_succeeds {V : Type*} (ops : Ops V) (zero : V) (left right : Point V) :
    ∃ state, P256MixedSchedule.run ops P256MixedProgram.program (initial zero left right) = some state ∧
      frameResult state = P256MixedAlgebra.result (P256MixedAlgebra.calculate ops left right) := by
  have done := complete_schedule ops zero left right
  cases execution : P256MixedSchedule.run ops P256MixedProgram.program (initial zero left right) with
  | none => rw [execution] at done; cases done
  | some state =>
      rw [execution] at done
      exact ⟨state, rfl, Option.some.inj done⟩

def snapshot {V : Type*} (state : State V) : V × V × V × V × V × Point V :=
  (state.frame 0, state.frame 1, state.frame 2, state.frame 3, state.frame 4, frameResult state)

set_option maxRecDepth 4096 in
theorem complete_snapshot {V : Type*} (ops : Ops V) (zero : V) (left right : Point V) :
    (P256MixedSchedule.run ops P256MixedProgram.program (initial zero left right)).map snapshot =
      some (left.x, left.y, left.z, right.x, right.y, P256MixedAlgebra.result (P256MixedAlgebra.calculate ops left right)) := by rfl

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
    ∃ state, P256MixedSchedule.run ops (P256MixedProgram.program.take count) (initial zero left right) = some state ∧
      P256PointScheduleBounds.Bounded P state := by
  obtain ⟨finalState, done, _⟩ := complete_succeeds ops zero left right
  exact P256MixedSchedule.every_prefix_bound P ops laws _ _ finalState
    (initial_bound P zero left right zeroBound leftBound rightBound) done count

end Cryptopals.P256MixedSource
