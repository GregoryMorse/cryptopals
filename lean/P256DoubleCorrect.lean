import P256DoubleSource
import P256DoubleGeometry

set_option autoImplicit false

/-! Complete source-schedule, literal-word, exact-raw and group composition.
The raw output theorem has no safety or on-curve hypothesis. Only the group
interpretation uses the explicit computed ten-gate check. -/
namespace Cryptopals.P256DoubleCorrect

open P256PointAlgebra P256CarryLimb

def runWords (input : Point Words) : Option (Point Words) :=
  (P256PointSchedule.run P256RawPointOps.words P256DoubleProgram.program
    (P256PointSchedule.initial P256PointPrimitiveAPI.zeros input)).bind P256PointSchedule.output

def runIntegers (input : Point Nat) : Option (Point Nat) :=
  (P256PointSchedule.run P256RawPointOps.integers P256DoubleProgram.program
    (P256PointSchedule.initial 0 input)).bind P256PointSchedule.output

def wordResult (input : Point Words) : Point Words := result (calculate P256RawPointOps.words input)

theorem words_return (input : Point Words) : runWords input = some (wordResult input) :=
  P256DoubleSource.complete_schedule P256RawPointOps.words P256PointPrimitiveAPI.zeros input

theorem integers_return (input : Point Nat) :
    runIntegers input = some (result (calculate P256RawPointOps.integers input)) :=
  P256DoubleSource.complete_schedule P256RawPointOps.integers 0 input

theorem output_bounded (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    bounded (wordResult input).x ∧ bounded (wordResult input).y ∧ bounded (wordResult input).z := by
  have output := P256RawPointOps.complete_output input within
  exact ⟨output.1.1, output.2.1.1, output.2.2.1⟩

theorem exact_raw_output (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    P256RawPointOps.packed (wordResult input) = result (calculate P256RawPointOps.integers (P256RawPointOps.packed input)) := by
  have output := P256RawPointOps.complete_output input within
  exact point_ext _ _ output.1.2 output.2.1.2 output.2.2.2

theorem unconditional_source_return (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    ∃ output, runWords input = some output ∧ (bounded output.x ∧ bounded output.y ∧ bounded output.z) ∧
      P256RawPointOps.packed output = result (calculate P256RawPointOps.integers (P256RawPointOps.packed input)) :=
  ⟨wordResult input, words_return input, output_bounded input within, exact_raw_output input within⟩

theorem packed_input_bounded (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    (P256RawPointOps.packed input).x < P256CarryFault.limbModulus ∧
      (P256RawPointOps.packed input).y < P256CarryFault.limbModulus ∧
      (P256RawPointOps.packed input).z < P256CarryFault.limbModulus :=
  ⟨P256InlineCorrect.pack_bounded _ within.1, P256InlineCorrect.pack_bounded _ within.2.1,
    P256InlineCorrect.pack_bounded _ within.2.2⟩

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

omit [DecidableEq F] in
theorem literal_word_field_formula (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z)
    (safe : P256DoubleField.Safe (P256RawPointOps.packed input)) :
    P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed (wordResult input))) =
      SchoofProjective.double (-3 : F) (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))) := by
  rw [exact_raw_output input within]
  exact P256DoubleGeometry.raw_formula _ (packed_input_bounded input within) safe

theorem complete_source_group (b : F) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : bounded input.x ∧ bounded input.y ∧ bounded input.z)
    (safe : P256DoubleField.Safe (P256RawPointOps.packed input))
    (represents : JacobianGroupArithmetic.Represents (-3) b
      (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))) P) :
    ∃ output, runWords input = some output ∧
      JacobianGroupArithmetic.Represents (-3) b
        (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed output))) (P + P) := by
  refine ⟨wordResult input, words_return input, ?_⟩
  rw [exact_raw_output input within]
  exact P256DoubleGeometry.raw_group b _ P (packed_input_bounded input within) safe represents

theorem checked_source_group (b : F) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : bounded input.x ∧ bounded input.y ∧ bounded input.z)
    (checked : P256DoubleField.safeCheck (P256RawPointOps.packed input) = true)
    (represents : JacobianGroupArithmetic.Represents (-3) b
      (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))) P) :
    ∃ output, runWords input = some output ∧
      JacobianGroupArithmetic.Represents (-3) b
        (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed output))) (P + P) :=
  complete_source_group b input P within ((P256DoubleField.safe_check_exact _).1 checked) represents

end Cryptopals.P256DoubleCorrect
