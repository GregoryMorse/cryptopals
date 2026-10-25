import P256DoubleCorrect
import P256FieldPrime

set_option autoImplicit false

/-! The group result in the actual P-256 field. Its primality is a proved
nine-node Lucas certificate; the ten reached-range checks remain explicit.
They are a diagnostic mathematical predicate, not a source-added guard. -/
namespace Cryptopals.P256DoubleConcrete

open P256CarryLimb P256PointAlgebra

abbrev Field := ZMod P256CarryFault.prime

theorem source_group (b : Field) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : bounded input.x ∧ bounded input.y ∧ bounded input.z)
    (safe : P256DoubleField.Safe (P256RawPointOps.packed input))
    (represents : JacobianGroupArithmetic.Represents (-3) b
      (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))) P) :
    ∃ output, P256DoubleCorrect.runWords input = some output ∧
      JacobianGroupArithmetic.Represents (-3) b
        (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed output))) (P + P) :=
  P256DoubleCorrect.complete_source_group b input P within safe represents

theorem checked_source_group (b : Field) (input : Point Words) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : bounded input.x ∧ bounded input.y ∧ bounded input.z)
    (checked : P256DoubleField.safeCheck (P256RawPointOps.packed input) = true)
    (represents : JacobianGroupArithmetic.Represents (-3) b
      (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))) P) :
    ∃ output, P256DoubleCorrect.runWords input = some output ∧
      JacobianGroupArithmetic.Represents (-3) b
        (P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed output))) (P + P) :=
  P256DoubleCorrect.checked_source_group b input P within checked represents

end Cryptopals.P256DoubleConcrete
