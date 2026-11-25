import P256ScalarGroupComplete

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.P256ExceptionalWordGroup66

open P256PointAlgebra (Point)
open P256CarryLimb P256CarryFault P256ScalarGroupPrimitives

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

/-- The zero scalar bypasses the finite checker and the complete word path
    returns a representation of the group identity. -/
theorem zero_scalar_word_group (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input)
    (represents : Rep b (P256RawPointOps.packed input) P) :
    ∃ output, P256ScalarRaw.runWords input P256ScalarZero.zeroScalar = some output ∧
      P256TableRaw.WordBound output ∧
      Rep b (P256RawPointOps.packed output) 0 := by
  have scalarBound : bounded P256ScalarZero.zeroScalar := by
    simp [bounded, P256ScalarZero.zeroScalar, radix]
  have checked : P256ScalarGroupComplete.check
      (P256RawPointOps.packed input) P256ScalarZero.zeroScalar = true := by
    simp [P256ScalarGroupComplete.check, P256ScalarZero.zeroScalar, pack, radix]
  obtain ⟨output, done, bounds, result⟩ :=
    P256ScalarGroupComplete.complete_word_group b input P within
      P256ScalarZero.zeroScalar scalarBound checked represents
  refine ⟨output, done, bounds, ?_⟩
  simpa [P256ScalarZero.zeroScalar, pack, radix] using result

/-- Projective infinity bypasses the checker for every bounded scalar; its
    word-level output represents the identity. -/
theorem infinity_scalar_word_group (b : F) (input : Point Words)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.WordBound input)
    (zeroZ : (P256RawPointOps.packed input).z % prime = 0)
    (scalar : Words) (scalarBound : bounded scalar)
    (represents : Rep b (P256RawPointOps.packed input) P) :
    ∃ output, P256ScalarRaw.runWords input scalar = some output ∧
      P256TableRaw.WordBound output ∧
      Rep b (P256RawPointOps.packed output) 0 := by
  have checked : P256ScalarGroupComplete.check
      (P256RawPointOps.packed input) scalar = true := by
    by_cases scalarZero : pack scalar = 0
    · simp [P256ScalarGroupComplete.check, scalarZero]
    · simp [P256ScalarGroupComplete.check, scalarZero, zeroZ]
  have pointZero : P = 0 :=
    (JacobianRepresentedDomain.infinity_iff_zero (-3) b
      (imported (P256RawPointOps.packed input)) P represents).1
      ((decode_zero_iff (F := F) (P256RawPointOps.packed input).z).2 zeroZ)
  obtain ⟨output, done, bounds, result⟩ :=
    P256ScalarGroupComplete.complete_word_group b input P within
      scalar scalarBound checked represents
  refine ⟨output, done, bounds, ?_⟩
  simpa [pointZero] using result

/-- Zero scalar also reaches the identity through the public integer API. -/
theorem zero_scalar_api_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (valid : P256ScalarComplete.Valid input 0)
    (represents : Rep b input P) :
    ∃ output, P256ScalarComplete.run input 0 = some output ∧
      P256TableRaw.IntegerBound output ∧ Rep b output 0 := by
  have checked : P256ScalarGroupComplete.check input (unpack 0) = true := by
    simp [P256ScalarGroupComplete.check, unpack, pack, radix]
  obtain ⟨output, done, bounds, result⟩ :=
    P256ScalarGroupComplete.complete_api_group b input P 0 valid checked represents
  refine ⟨output, done, bounds, ?_⟩
  simpa using result

/-- Every admitted public scalar on a projective infinity input denotes the
    group identity. -/
theorem infinity_scalar_api_group (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point)
    (scalar : Nat) (valid : P256ScalarComplete.Valid input scalar)
    (zeroZ : input.z % prime = 0)
    (represents : Rep b input P) :
    ∃ output, P256ScalarComplete.run input scalar = some output ∧
      P256TableRaw.IntegerBound output ∧ Rep b output 0 := by
  have checked : P256ScalarGroupComplete.check input (unpack scalar) = true := by
    by_cases scalarZero : pack (unpack scalar) = 0
    · simp [P256ScalarGroupComplete.check, scalarZero]
    · simp [P256ScalarGroupComplete.check, scalarZero, zeroZ]
  have pointZero : P = 0 :=
    (JacobianRepresentedDomain.infinity_iff_zero (-3) b
      (imported input) P represents).1
      ((decode_zero_iff (F := F) input.z).2 zeroZ)
  obtain ⟨output, done, bounds, result⟩ :=
    P256ScalarGroupComplete.complete_api_group b input P scalar valid checked represents
  refine ⟨output, done, bounds, ?_⟩
  simpa [pointZero] using result

end Cryptopals.P256ExceptionalWordGroup66
