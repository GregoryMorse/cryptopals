import P256MixedSource
import P256MixedGeometry
import P256MixedOutput
import P256DoubleCorrect
import P256DoublePrefixes
import P256FieldPrime

set_option autoImplicit false

/-! Complete mixed-add value computation: literal arithmetic schedule,
both literal SIMD selections and every output store. Raw return is proved
for all bounded inputs and all selector flags, including aliasing low words. -/
namespace Cryptopals.P256MixedCorrect

open P256PointAlgebra P256CarryLimb

def vectorInitial (frame : Nat → Words) : P256SimdMachine.State :=
  ⟨fun _ => 0, fun _ => 0, frame, fun _ => P256PointPrimitiveAPI.zeros⟩

def finish (frame : Nat → Words) (selector zeroFlag : Nat) : Point Words :=
  P256MixedOutput.result (P256SimdMachine.run P256MixedOutputProgram.one selector zeroFlag
    P256MixedOutputProgram.program (vectorInitial frame))

theorem vector_initial_bound (frame : Nat → Words) (within : ∀ i, bounded (frame i)) :
    P256SimdMachine.Bounded (vectorInitial frame) :=
  ⟨fun _ => by change (0 : Nat) < P256SimdLane.vectorRadix; decide,
    fun _ => by change (0 : Nat) < P256SimdLane.laneRadix; decide,
    within, fun _ => P256PointPrimitiveAPI.zeros_bounded⟩

theorem vector_output_exact (frame : Nat → Words) (within : ∀ i, bounded (frame i)) (selector zeroFlag : Nat) :
    finish frame selector zeroFlag = P256MixedOutput.selected P256MixedOutputProgram.one selector zeroFlag frame :=
  P256MixedOutput.literal_output (vectorInitial frame) selector zeroFlag within P256MixedOutput.one_bounded

theorem vector_every_prefix (frame : Nat → Words) (within : ∀ i, bounded (frame i)) (selector zeroFlag count : Nat) :
    P256SimdMachine.Bounded (P256SimdMachine.run P256MixedOutputProgram.one selector zeroFlag
      (P256MixedOutputProgram.program.take count) (vectorInitial frame)) :=
  P256SimdMachine.every_prefix _ _ _ _ _ P256MixedOutput.one_bounded (vector_initial_bound frame within) count

def choose {V : Type*} (one : V) (selector zeroFlag : Nat) (left right core : Point V) : Point V :=
  if zeroFlag % P256SimdLane.laneRadix = 0 then ⟨right.x, right.y, one⟩
  else if selector % P256SimdLane.laneRadix = 0 then left else core

def wordResult (left right : Point Words) (selector zeroFlag : Nat) : Point Words :=
  choose P256MixedOutputProgram.one selector zeroFlag left right
    (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.words left right))

def integerResult (left right : Point Nat) (selector zeroFlag : Nat) : Point Nat :=
  choose (pack P256MixedOutputProgram.one) selector zeroFlag left right
    (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.integers left right))

def runWords (left right : Point Words) (selector zeroFlag : Nat) : Option (Point Words) :=
  (P256MixedSchedule.run P256RawPointOps.words P256MixedProgram.program
    (P256MixedSource.initial P256PointPrimitiveAPI.zeros left right)).map (fun state => finish state.frame selector zeroFlag)

theorem every_word_prefix (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) (count : Nat) :
    ∃ state, P256MixedSchedule.run P256RawPointOps.words (P256MixedProgram.program.take count)
      (P256MixedSource.initial P256PointPrimitiveAPI.zeros left right) = some state ∧
      P256PointScheduleBounds.Bounded bounded state :=
  P256MixedSource.every_prefix bounded P256RawPointOps.words P256DoublePrefixes.word_operations_closed
    P256PointPrimitiveAPI.zeros left right P256PointPrimitiveAPI.zeros_bounded leftBound rightBound count

theorem every_integer_prefix (left right : Point Nat)
    (leftBound : left.x < P256CarryFault.limbModulus ∧ left.y < P256CarryFault.limbModulus ∧ left.z < P256CarryFault.limbModulus)
    (rightBound : right.x < P256CarryFault.limbModulus ∧ right.y < P256CarryFault.limbModulus ∧ right.z < P256CarryFault.limbModulus) (count : Nat) :
    ∃ state, P256MixedSchedule.run P256RawPointOps.integers (P256MixedProgram.program.take count)
      (P256MixedSource.initial 0 left right) = some state ∧
      P256PointScheduleBounds.Bounded (fun v => v < P256CarryFault.limbModulus) state :=
  P256MixedSource.every_prefix _ P256RawPointOps.integers P256RawPointOps.integer_primitive_bounds
    0 left right (by decide) leftBound rightBound count

theorem words_return (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    runWords left right selector zeroFlag = some (wordResult left right selector zeroFlag) := by
  obtain ⟨state, done, _⟩ := P256MixedSource.complete_succeeds P256RawPointOps.words P256PointPrimitiveAPI.zeros left right
  have bounds := P256MixedSchedule.run_bound bounded _ P256DoublePrefixes.word_operations_closed _ _ state
    (P256MixedSource.initial_bound bounded _ left right P256PointPrimitiveAPI.zeros_bounded leftBound rightBound) done
  have view := P256MixedSource.complete_snapshot P256RawPointOps.words P256PointPrimitiveAPI.zeros left right
  rw [done, Option.map_some, Option.some.injEq] at view
  have v0 := congrArg (fun v => v.1) view
  have v1 := congrArg (fun v => v.2.1) view
  have v2 := congrArg (fun v => v.2.2.1) view
  have v3 := congrArg (fun v => v.2.2.2.1) view
  have v4 := congrArg (fun v => v.2.2.2.2.1) view
  have vc := congrArg (fun v => v.2.2.2.2.2) view
  rw [runWords, done, Option.map_some, vector_output_exact state.frame bounds.2.2.1]
  unfold P256MixedOutput.selected wordResult choose
  dsimp only [P256MixedSource.snapshot, P256MixedSource.frameResult] at v0 v1 v2 v3 v4 vc
  simp only [v0, v1, v2, v3, v4]
  split_ifs <;> first | rfl | exact congrArg some vc

theorem exact_raw_core (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    P256RawPointOps.packed (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.words left right)) =
      P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.integers
        (P256RawPointOps.packed left) (P256RawPointOps.packed right)) := by
  have related := P256MixedRaw.complete_output left right leftBound rightBound
  exact point_ext _ _ related.1.2 related.2.1.2 related.2.2.2

theorem exact_raw_output (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    P256RawPointOps.packed (wordResult left right selector zeroFlag) =
      integerResult (P256RawPointOps.packed left) (P256RawPointOps.packed right) selector zeroFlag := by
  unfold wordResult integerResult choose
  split_ifs <;> first | rfl | exact exact_raw_core left right leftBound rightBound

theorem output_bounded (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    bounded (wordResult left right selector zeroFlag).x ∧ bounded (wordResult left right selector zeroFlag).y ∧
      bounded (wordResult left right selector zeroFlag).z := by
  have related := P256MixedRaw.complete_output left right leftBound rightBound
  unfold wordResult choose
  split_ifs
  · exact ⟨rightBound.1, rightBound.2.1, P256MixedOutput.one_bounded⟩
  · exact leftBound
  · exact ⟨related.1.1, related.2.1.1, related.2.2.1⟩

theorem unconditional_source_return (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    ∃ output, runWords left right selector zeroFlag = some output ∧
      (bounded output.x ∧ bounded output.y ∧ bounded output.z) ∧ P256RawPointOps.packed output =
        integerResult (P256RawPointOps.packed left) (P256RawPointOps.packed right) selector zeroFlag :=
  ⟨wordResult left right selector zeroFlag, words_return left right selector zeroFlag leftBound rightBound,
    output_bounded left right selector zeroFlag leftBound rightBound,
    exact_raw_output left right selector zeroFlag leftBound rightBound⟩

end Cryptopals.P256MixedCorrect
