import P256ManualObservationProgram

set_option autoImplicit false

/-! The x-only manual alternative retains the full/infinity distinction
and deliberately does not resolve sign. Both profiles use the same bounded
raw API and independent manual reference, with no field inversion. -/
namespace Cryptopals.P256ManualXObservation

open P256CurveParameters P256CarryFault P256ManualObservationProgram

def xCompare (left right : P256PointAlgebra.Point Nat) : Bool :=
  decide (if left.z % prime = 0 ∨ right.z % prime = 0 then
    left.z % prime = 0 ∧ right.z % prime = 0 else
    (left.x * right.z ^ 2) % prime = (right.x * left.z ^ 2) % prime)

def sameX (left right : SchoofProjective.Point Field) : Prop :=
  if left.z = 0 ∨ right.z = 0 then left.z = 0 ∧ right.z = 0 else
    left.x * right.z ^ 2 = right.x * left.z ^ 2

def projected (point : SchoofProjective.Point Field) : Option Field :=
  P256ObservationCoordinates.xCoordinate (SchoofProjective.affine point)

theorem same_x_iff_projected (left right : SchoofProjective.Point Field) :
    sameX left right ↔ projected left = projected right := by
  by_cases leftZero : left.z = 0 <;> by_cases rightZero : right.z = 0
  all_goals simp only [sameX, projected, SchoofProjective.affine, leftZero, rightZero,
    true_or, or_true, false_or, ↓reduceIte, true_and, false_and, and_self,
    P256ObservationCoordinates.xCoordinate, reduceCtorEq, Option.some.injEq]
  exact (div_eq_div_iff (pow_ne_zero 2 leftZero) (pow_ne_zero 2 rightZero)).symm

theorem divided_same_x (left right : SchoofProjective.Point Field) :
    sameX (divided left) (divided right) ↔ sameX left right := by
  have nonzero := P256FieldPrimitives.modulus_nonzero (F := Field)
  have formula (a z : Field) : a / (limbModulus : Field) * (z / (limbModulus : Field)) ^ 2 =
      (a * z ^ 2) / (limbModulus : Field) ^ 3 := by field_simp
  simp only [sameX, divided, div_eq_zero_iff, nonzero, or_false,
    formula, div_left_inj' (pow_ne_zero 3 nonzero)]

theorem x_compare_plain (left right : P256PointAlgebra.Point Nat) :
    xCompare left right = true ↔ sameX
      (JacobianBatchDecode.importPoint prime (integerPoint left))
      (JacobianBatchDecode.importPoint prime (integerPoint right)) := by
  have cross : (left.x : Field) * (right.z : Field) ^ 2 = (right.x : Field) * (left.z : Field) ^ 2 ↔
      (left.x * right.z ^ 2) % prime = (right.x * left.z ^ 2) % prime := by
    have casted := P256SignedPublicCheck.nat_cast_eq_iff (left.x * right.z ^ 2) (right.x * left.z ^ 2)
    push_cast at casted
    exact casted
  simp only [xCompare, decide_eq_true_eq, sameX, JacobianBatchDecode.importPoint,
    integerPoint, P256SignedPublicCheck.nat_cast_zero_iff, cross]

theorem x_compare_exact (left right : P256PointAlgebra.Point Nat) :
    xCompare left right = true ↔
      P256ObservationCoordinates.xCoordinate (P256ObservationCoordinates.normalize (F := Field) left) =
        P256ObservationCoordinates.xCoordinate (P256ObservationCoordinates.normalize right) := by
  rw [x_compare_plain]
  change _ ↔ projected (P256ScalarGroupPrimitives.imported (F := Field) left) =
    projected (P256ScalarGroupPrimitives.imported right)
  rw [imported_is_divided, imported_is_divided, ← same_x_iff_projected, divided_same_x]

def compareRun (input expected : P256PointAlgebra.Point Nat) (scalar : Nat) : Bool :=
  match P256ScalarComplete.run input scalar with
  | none => false
  | some output => xCompare output expected

theorem compare_run_exact (input expected : P256PointAlgebra.Point Nat) (scalar : Nat) :
    compareRun input expected scalar = P256ScalarObservation.xAgreement
      (P256ScalarObservation.normalizedRun (F := Field) input scalar)
      (P256ObservationCoordinates.normalize (F := Field) expected) := by
  cases result : P256ScalarComplete.run input scalar with
  | none => simp only [compareRun, result, P256ScalarObservation.normalizedRun,
      Option.map_none, P256ScalarObservation.xAgreement, reduceCtorEq, decide_false]
  | some output =>
      apply Bool.eq_iff_iff.mpr
      simp only [compareRun, result, P256ScalarObservation.normalizedRun, Option.map_some,
        P256ScalarObservation.xAgreement, decide_eq_true_eq, Option.some.injEq, x_compare_exact]

def predictX (input : P256PointAlgebra.Point Nat) (multiplier scalar : Nat) : Bool :=
  compareRun input (reference multiplier scalar) scalar

theorem predict_x_exact (multiplier scalar : Nat) :
    predictX (P256KnownLogProposal.rawPoint multiplier) multiplier scalar =
      P256ObservationCertificate.xOutcome (coefficient : Field) (P256KnownLogProposal.rawPoint multiplier)
        ((multiplier : Int) • generator) scalar := by
  simpa only [predictX, P256ObservationCertificate.xOutcome, reference_represents] using
    compare_run_exact (P256KnownLogProposal.rawPoint multiplier) (reference multiplier scalar) scalar

inductive Mode where
  | full
  | xOnly

def predict (mode : Mode) (input : P256PointAlgebra.Point Nat) (multiplier scalar : Nat) : Bool :=
  match mode with
  | .full => predictFull input multiplier scalar
  | .xOnly => predictX input multiplier scalar

def outcome (mode : Mode) (input : P256PointAlgebra.Point Nat) (multiplier scalar : Nat) : Bool :=
  match mode with
  | .full => P256ObservationCertificate.fullOutcome (coefficient : Field) input ((multiplier : Int) • generator) scalar
  | .xOnly => P256ObservationCertificate.xOutcome (coefficient : Field) input ((multiplier : Int) • generator) scalar

theorem predict_exact (mode : Mode) (multiplier scalar : Nat) :
    predict mode (P256KnownLogProposal.rawPoint multiplier) multiplier scalar =
      outcome mode (P256KnownLogProposal.rawPoint multiplier) multiplier scalar := by
  cases mode
  · exact predict_full_exact multiplier scalar
  · exact predict_x_exact multiplier scalar

end Cryptopals.P256ManualXObservation
