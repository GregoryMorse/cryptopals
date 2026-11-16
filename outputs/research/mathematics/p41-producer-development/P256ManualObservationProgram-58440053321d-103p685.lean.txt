import P256KnownLogProposal

set_option autoImplicit false

/-! Inversion-free manual comparison of raw Montgomery projective points.
The independent expected point is a manual fixed-base multiplication after
an exact order reduction. No vulnerable result is assumed correct. -/
namespace Cryptopals.P256ManualObservationProgram

open P256CurveParameters P256CarryFault P256KnownLogProposal

def integerPoint (point : P256PointAlgebra.Point Nat) : IntegerJacobianArithmetic.Point :=
  ⟨point.x, point.y, point.z⟩

def fullCompare (left right : P256PointAlgebra.Point Nat) : Bool :=
  P256SignedPublicCheck.sameCoordinates (integerPoint left) (integerPoint right)

def divided (point : SchoofProjective.Point Field) : SchoofProjective.Point Field :=
  ⟨point.x / (limbModulus : Field), point.y / (limbModulus : Field), point.z / (limbModulus : Field)⟩

theorem imported_is_divided (point : P256PointAlgebra.Point Nat) :
    P256ScalarGroupPrimitives.imported (F := Field) point =
      divided (JacobianBatchDecode.importPoint prime (integerPoint point)) := rfl

theorem divided_same_point (left right : SchoofProjective.Point Field) :
    SchoofProjective.samePoint (divided left) (divided right) ↔ SchoofProjective.samePoint left right := by
  have nonzero := P256FieldPrimitives.modulus_nonzero (F := Field)
  have xFormula (a z : Field) : a / (limbModulus : Field) * (z / (limbModulus : Field)) ^ 2 =
      (a * z ^ 2) / (limbModulus : Field) ^ 3 := by field_simp
  have yFormula (a z : Field) : a / (limbModulus : Field) * (z / (limbModulus : Field)) ^ 3 =
      (a * z ^ 3) / (limbModulus : Field) ^ 4 := by field_simp
  simp only [SchoofProjective.samePoint, divided, div_eq_zero_iff, nonzero, or_false,
    xFormula, yFormula, div_left_inj' (pow_ne_zero 3 nonzero), div_left_inj' (pow_ne_zero 4 nonzero)]

theorem full_compare_exact (left right : P256PointAlgebra.Point Nat) :
    fullCompare left right = true ↔
      P256ObservationCoordinates.normalize (F := Field) left = P256ObservationCoordinates.normalize right := by
  rw [fullCompare, P256SignedPublicCheck.same_coordinates_exact]
  rw [P256ObservationCoordinates.normalize, P256ObservationCoordinates.normalize,
    imported_is_divided, imported_is_divided, ← SchoofProjective.samePoint_iff_affine, divided_same_point]

def reference (multiplier scalar : Nat) : P256PointAlgebra.Point Nat :=
  rawPoint (multiplier * scalar % order)

theorem reference_represents (multiplier scalar : Nat) :
    P256ObservationCoordinates.normalize (F := Field) (reference multiplier scalar) =
      AffinePointArithmetic.encode ((scalar : Int) • ((multiplier : Int) • generator)) := by
  have within : multiplier * scalar % order < order := Nat.mod_lt _ (by decide)
  have represented := raw_point_represents (multiplier * scalar % order) within
  change P256ObservationCoordinates.normalize (F := Field) (reference multiplier scalar) = _
  change P256ScalarGroupPrimitives.Rep (coefficient : Field) (reference multiplier scalar)
    ((scalar : Int) • ((multiplier : Int) • generator))
  have reduced : ((multiplier * scalar % order : Nat) : Int) • generator =
      (scalar : Int) • ((multiplier : Int) • generator) := by
    simp only [natCast_zsmul, ← mul_nsmul]
    rw [← P256CurveCardinality.generator_exact_order, mod_addOrderOf_nsmul]
  simpa only [reference, reduced] using represented

def compareRun (input expected : P256PointAlgebra.Point Nat) (scalar : Nat) : Bool :=
  match P256ScalarComplete.run input scalar with
  | none => false
  | some output => fullCompare output expected

theorem compare_run_exact (input expected : P256PointAlgebra.Point Nat) (scalar : Nat) :
    compareRun input expected scalar = P256ScalarObservation.fullAgreement
      (P256ScalarObservation.normalizedRun (F := Field) input scalar)
      (P256ObservationCoordinates.normalize (F := Field) expected) := by
  cases result : P256ScalarComplete.run input scalar with
  | none => simp only [compareRun, result,
      P256ScalarObservation.normalizedRun, Option.map_none, P256ScalarObservation.fullAgreement,
      reduceCtorEq, decide_false]
  | some output =>
      apply Bool.eq_iff_iff.mpr
      simp only [compareRun, result,
        P256ScalarObservation.normalizedRun, Option.map_some,
        P256ScalarObservation.full_agreement_iff, Option.some.injEq,
        full_compare_exact]

def predictFull (input : P256PointAlgebra.Point Nat) (multiplier scalar : Nat) : Bool :=
  compareRun input (reference multiplier scalar) scalar

theorem predict_full_exact (multiplier scalar : Nat) :
    predictFull (rawPoint multiplier) multiplier scalar =
      P256ObservationCertificate.fullOutcome (coefficient : Field) (rawPoint multiplier)
        ((multiplier : Int) • generator) scalar := by
  simpa only [predictFull, P256ObservationCertificate.fullOutcome, reference_represents] using
    compare_run_exact (rawPoint multiplier) (reference multiplier scalar) scalar

end Cryptopals.P256ManualObservationProgram
