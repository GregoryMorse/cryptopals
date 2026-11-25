import P256ScalarGroupComplete

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.P256ExceptionalScalarGroup66

open P256PointAlgebra (Point)
open P256CarryLimb P256CarryFault P256ScalarGroupPrimitives

theorem zero_scalar_packed : pack P256ScalarZero.zeroScalar = 0 := by decide

/-- The zero scalar bypasses the finite table and loop checker. -/
theorem zero_scalar_checked (input : Point Nat) :
    P256ScalarGroupComplete.check input P256ScalarZero.zeroScalar = true := by
  simp [P256ScalarGroupComplete.check, zero_scalar_packed]

/-- A projective infinity input bypasses the checker for every scalar. -/
theorem infinity_checked (input : Point Nat) (scalar : Words)
    (zeroZ : input.z % prime = 0) :
    P256ScalarGroupComplete.check input scalar = true := by
  by_cases scalarZero : pack scalar = 0
  · simp [P256ScalarGroupComplete.check, scalarZero]
  · simp [P256ScalarGroupComplete.check, scalarZero, zeroZ]

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

/-- The full source-shaped scalar path denotes the group identity at zero. -/
theorem zero_scalar_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input)
    (represents : Rep b input P) :
    Rep b (P256ScalarRaw.runIntegers input P256ScalarZero.zeroScalar) 0 := by
  have scalarBound : bounded P256ScalarZero.zeroScalar := by
    simp [bounded, P256ScalarZero.zeroScalar, radix]
  have result := P256ScalarGroupComplete.complete_integer_group b input P within
    P256ScalarZero.zeroScalar scalarBound (zero_scalar_checked input) represents
  simpa [zero_scalar_packed] using result

/-- The projective infinity branch denotes the identity at every bounded scalar. -/
theorem infinity_scalar_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input)
    (zeroZ : input.z % prime = 0) (scalar : Words)
    (scalarBound : bounded scalar)
    (represents : Rep b input P) :
    Rep b (P256ScalarRaw.runIntegers input scalar) 0 := by
  have pointZero : P = 0 :=
    (JacobianRepresentedDomain.infinity_iff_zero (-3) b (imported input) P
      represents).1 ((decode_zero_iff (F := F) input.z).2 zeroZ)
  have result := P256ScalarGroupComplete.complete_integer_group b input P within
    scalar scalarBound (infinity_checked input scalar zeroZ) represents
  simpa [pointZero] using result

end Cryptopals.P256ExceptionalScalarGroup66
