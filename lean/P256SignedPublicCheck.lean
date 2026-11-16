import P256CurveCardinality

set_option autoImplicit false

/-! An independent manual final verifier: canonical integer Jacobian
binary multiplication and inversion-free projective cross products.
No vulnerable Montgomery scalar code or group scalar library operation
appears in the executable check. The group operation is its proved reference. -/
namespace Cryptopals.P256SignedPublicCheck

open P256CurveParameters
open P256CarryFault (prime)

def sameCoordinates (left right : IntegerJacobianArithmetic.Point) : Bool :=
  decide (if left.z % prime = 0 ∨ right.z % prime = 0 then
      left.z % prime = 0 ∧ right.z % prime = 0 else
      (left.x * right.z ^ 2) % prime = (right.x * left.z ^ 2) % prime ∧
      (left.y * right.z ^ 3) % prime = (right.y * left.z ^ 3) % prime)

def liftCoordinates : Option (Nat × Nat) → IntegerJacobianArithmetic.Point
  | none => ⟨0, 1, 0⟩
  | some (x, y) => ⟨x, y, 1⟩

def manualOutput (candidate : Nat) : IntegerJacobianArithmetic.Point :=
  IntegerJacobianScalar.run prime (-3)
    (AffineCanonicalCoordinates.pointCoordinates prime generator) 256 candidate P256GeneratorOrder.point00

def manualTest (coordinates : Option (Nat × Nat)) (candidate : Nat) : Bool :=
  if candidate < order then sameCoordinates (manualOutput candidate) (liftCoordinates coordinates) else false

theorem nat_cast_eq_iff (left right : Nat) :
    (left : Field) = (right : Field) ↔ left % prime = right % prime := by
  rw [CharP.natCast_eq_natCast Field prime]
  rfl

theorem nat_cast_zero_iff (value : Nat) : (value : Field) = 0 ↔ value % prime = 0 := by
  simpa only [Nat.cast_zero, Nat.zero_mod] using nat_cast_eq_iff value 0

theorem same_coordinates_exact (left right : IntegerJacobianArithmetic.Point) :
    sameCoordinates left right = true ↔
      SchoofProjective.samePoint (JacobianBatchDecode.importPoint prime left)
        (JacobianBatchDecode.importPoint prime right) := by
  have xCross : (left.x : Field) * (right.z : Field) ^ 2 = (right.x : Field) * (left.z : Field) ^ 2 ↔
      (left.x * right.z ^ 2) % prime = (right.x * left.z ^ 2) % prime := by
    have result := nat_cast_eq_iff (left.x * right.z ^ 2) (right.x * left.z ^ 2)
    push_cast at result
    exact result
  have yCross : (left.y : Field) * (right.z : Field) ^ 3 = (right.y : Field) * (left.z : Field) ^ 3 ↔
      (left.y * right.z ^ 3) % prime = (right.y * left.z ^ 3) % prime := by
    have result := nat_cast_eq_iff (left.y * right.z ^ 3) (right.y * left.z ^ 3)
    push_cast at result
    exact result
  simp only [sameCoordinates, decide_eq_true_eq, SchoofProjective.samePoint,
    JacobianBatchDecode.importPoint, nat_cast_zero_iff, xCross, yCross]

theorem same_coordinates_normalized (left right : IntegerJacobianArithmetic.Point) :
    sameCoordinates left right = true ↔
      SchoofProjective.affine (JacobianBatchDecode.importPoint prime left) =
        SchoofProjective.affine (JacobianBatchDecode.importPoint prime right) := by
  rw [same_coordinates_exact, SchoofProjective.samePoint_iff_affine]

theorem lifted_public_represents (point : curve.Point) :
    SchoofProjective.affine
      (JacobianBatchDecode.importPoint prime (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates prime point))) =
        AffinePointArithmetic.encode point := by
  have lift : JacobianBatchDecode.importPoint prime
      (liftCoordinates (AffineCanonicalCoordinates.pointCoordinates prime point)) =
        JacobianGroupArithmetic.lift
          (AffineCanonicalCoordinates.importCoordinates prime (AffineCanonicalCoordinates.pointCoordinates prime point)) := by
    cases shape : AffineCanonicalCoordinates.pointCoordinates prime point with
    | none => simp [liftCoordinates, JacobianBatchDecode.importPoint,
        AffineCanonicalCoordinates.importCoordinates, JacobianGroupArithmetic.lift, SchoofProjective.infinity]
    | some coordinates =>
        obtain ⟨x, y⟩ := coordinates
        simp [liftCoordinates, JacobianBatchDecode.importPoint,
          AffineCanonicalCoordinates.importCoordinates, JacobianGroupArithmetic.lift]
  rw [lift, JacobianGroupArithmetic.affine_lift]
  exact AffineCanonicalCoordinates.import_export prime (AffinePointArithmetic.encode point)

theorem manual_output_represents (candidate : Nat) (within : candidate < order) :
    SchoofProjective.affine (JacobianBatchDecode.importPoint prime (manualOutput candidate)) =
      AffinePointArithmetic.encode (candidate • generator) := by
  have width : candidate < 2 ^ 256 := within.trans_le order_width.2
  have canonical : IntegerJacobianArithmetic.Canonical prime P256GeneratorOrder.point00 := by
    unfold IntegerJacobianArithmetic.Canonical P256GeneratorOrder.point00
    decide
  have result := P256GeneratorOrder.run_generator 256 candidate P256GeneratorOrder.point00 0
    width canonical P256GeneratorOrder.initial_represents
  simpa only [manualOutput, JacobianGroupArithmetic.Represents, Nat.mul_zero, Nat.zero_add] using result

theorem manual_test_exact (point : curve.Point) (candidate : Nat) :
    manualTest (AffineCanonicalCoordinates.pointCoordinates prime point) candidate = true ↔
      candidate < order ∧ candidate • generator = point := by
  by_cases within : candidate < order
  · rw [manualTest, ite_eq_left within, same_coordinates_normalized,
      manual_output_represents candidate within, lifted_public_represents]
    simp only [within, true_and]
    exact (AffinePointArithmetic.encode_injective (-3 : Field) (coefficient : Field)).eq_iff
  · simp only [manualTest, within, ↓reduceIte, Bool.false_eq_true, false_and]

end Cryptopals.P256SignedPublicCheck
