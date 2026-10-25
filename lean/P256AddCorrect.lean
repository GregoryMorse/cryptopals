import P256AddSource
import P256AddGeometry
import P256DoublePrefixes
import P256DoubleCorrect
import P256FieldPrime

set_option autoImplicit false

/-! Complete full addition including its literal 128-bit output tail.
Raw return is unconditional on bounded inputs. Group correctness has the
explicit reached-range and finite/non-equal domain of this source body. -/
namespace Cryptopals.P256AddCorrect

open P256PointAlgebra P256CarryLimb

def vectorInitial (frame : Nat → Words) : P256VectorCopy.State :=
  ⟨fun _ => 0, frame, fun _ => P256PointPrimitiveAPI.zeros⟩

def finish (frame : Nat → Words) : Point Words :=
  P256VectorCopy.result (P256VectorCopy.run P256AddProgram.vectorProgram (vectorInitial frame))

theorem vector_initial_bound (frame : Nat → Words) (within : ∀ i, bounded (frame i)) :
    P256VectorCopy.Bounded (vectorInitial frame) :=
  ⟨fun _ => by change (0 : Nat) < radix ^ 2; decide, within, fun _ => P256PointPrimitiveAPI.zeros_bounded⟩

theorem vector_output_exact (frame : Nat → Words) (within : ∀ i, bounded (frame i)) :
    finish frame = ⟨frame 6, frame 7, frame 8⟩ := by
  rw [finish, P256AddProgram.vector_source_exact]
  exact P256VectorCopy.complete_copy (vectorInitial frame) within

theorem vector_every_prefix (frame : Nat → Words) (within : ∀ i, bounded (frame i)) (count : Nat) :
    P256VectorCopy.Bounded (P256VectorCopy.run (P256AddProgram.vectorProgram.take count) (vectorInitial frame)) :=
  P256VectorCopy.every_prefix _ _ (vector_initial_bound frame within) count

def runWords (left right : Point Words) : Option (Point Words) :=
  (P256PointSchedule.run P256RawPointOps.words P256AddProgram.program
    (P256AddSource.initial P256PointPrimitiveAPI.zeros left right)).map (fun state => finish state.frame)

def runIntegers (left right : Point Nat) : Option (Point Nat) :=
  (P256PointSchedule.run P256RawPointOps.integers P256AddProgram.program
    (P256AddSource.initial 0 left right)).map P256AddSource.frameResult

def wordResult (left right : Point Words) : Point Words :=
  P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.words left right)

theorem every_word_prefix (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) (count : Nat) :
    ∃ state, P256PointSchedule.run P256RawPointOps.words (P256AddProgram.program.take count)
      (P256AddSource.initial P256PointPrimitiveAPI.zeros left right) = some state ∧
      P256PointScheduleBounds.Bounded bounded state :=
  P256AddSource.every_prefix bounded P256RawPointOps.words P256DoublePrefixes.word_operations_closed
    P256PointPrimitiveAPI.zeros left right P256PointPrimitiveAPI.zeros_bounded leftBound rightBound count

theorem every_integer_prefix (left right : Point Nat)
    (leftBound : left.x < P256CarryFault.limbModulus ∧ left.y < P256CarryFault.limbModulus ∧ left.z < P256CarryFault.limbModulus)
    (rightBound : right.x < P256CarryFault.limbModulus ∧ right.y < P256CarryFault.limbModulus ∧ right.z < P256CarryFault.limbModulus) (count : Nat) :
    ∃ state, P256PointSchedule.run P256RawPointOps.integers (P256AddProgram.program.take count)
      (P256AddSource.initial 0 left right) = some state ∧
      P256PointScheduleBounds.Bounded (fun v => v < P256CarryFault.limbModulus) state :=
  P256AddSource.every_prefix _ P256RawPointOps.integers P256RawPointOps.integer_primitive_bounds
    0 left right (by decide) leftBound rightBound count

theorem words_return (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) : runWords left right = some (wordResult left right) := by
  obtain ⟨state, done, result⟩ := P256AddSource.complete_succeeds P256RawPointOps.words P256PointPrimitiveAPI.zeros left right
  have bounds := P256PointScheduleBounds.run_bound bounded _ P256DoublePrefixes.word_operations_closed _ _ state
    (P256AddSource.initial_bound bounded _ left right P256PointPrimitiveAPI.zeros_bounded leftBound rightBound) done
  rw [runWords, done, Option.map_some, vector_output_exact state.frame bounds.2.2.1]
  exact congrArg some result

theorem integers_return (left right : Point Nat) :
    runIntegers left right = some (P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers left right)) :=
  P256AddSource.complete_schedule P256RawPointOps.integers 0 left right

theorem exact_raw_output (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    P256RawPointOps.packed (wordResult left right) =
      P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers (P256RawPointOps.packed left) (P256RawPointOps.packed right)) := by
  have related := P256AddRaw.complete_output left right leftBound rightBound
  exact point_ext _ _ related.1.2 related.2.1.2 related.2.2.2

theorem output_bounded (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    bounded (wordResult left right).x ∧ bounded (wordResult left right).y ∧ bounded (wordResult left right).z := by
  have related := P256AddRaw.complete_output left right leftBound rightBound
  exact ⟨related.1.1, related.2.1.1, related.2.2.1⟩

theorem unconditional_source_return (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    ∃ output, runWords left right = some output ∧ (bounded output.x ∧ bounded output.y ∧ bounded output.z) ∧
      P256RawPointOps.packed output = P256AddAlgebra.result
        (P256AddAlgebra.calculate P256RawPointOps.integers (P256RawPointOps.packed left) (P256RawPointOps.packed right)) :=
  ⟨wordResult left right, words_return left right leftBound rightBound,
    output_bounded left right leftBound rightBound, exact_raw_output left right leftBound rightBound⟩

variable {F : Type*} [Field F] [CharP F P256CarryFault.prime]

theorem literal_field_formula (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256AddField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right)) :
    P256DoubleGeometry.projective (P256DoubleField.decoded (F := F) (P256RawPointOps.packed (wordResult left right))) =
      SchoofProjective.addDistinct (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed left)))
        (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed right))) := by
  rw [exact_raw_output left right leftBound rightBound]
  exact P256AddGeometry.raw_formula _ _ (P256DoubleCorrect.packed_input_bounded left leftBound)
    (P256DoubleCorrect.packed_input_bounded right rightBound) safe

end Cryptopals.P256AddCorrect
