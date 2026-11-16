import P256SignedPublicCheck
import P256ObservationCertificate

set_option autoImplicit false

/-! One bounded known-log point proposal. The point is computed by the
independent manual Jacobian loop, not by the vulnerable implementation or
a group scalar library call. Coordinate conversion needs no inverse. -/
namespace Cryptopals.P256KnownLogProposal

open P256CurveParameters P256CarryFault

def encode (value : Nat) : Nat := value * limbModulus % prime

def encodePoint (point : IntegerJacobianArithmetic.Point) : P256PointAlgebra.Point Nat :=
  ⟨encode point.x, encode point.y, encode point.z⟩

def rawPoint (multiplier : Nat) : P256PointAlgebra.Point Nat :=
  encodePoint (P256SignedPublicCheck.manualOutput multiplier)

theorem encode_bounded (value : Nat) : encode value < prime :=
  Nat.mod_lt _ (by decide)

theorem encode_raw_bound (value : Nat) : encode value < limbModulus :=
  (encode_bounded value).trans (by decide)

theorem encode_decodes (value : Nat) :
    P256FieldPrimitives.decode (encode value) = (value : Field) := by
  unfold P256FieldPrimitives.decode encode
  rw [P256FieldPrimitives.cast_mod]
  push_cast
  exact mul_div_cancel_right₀ _ P256FieldPrimitives.modulus_nonzero

theorem encode_point_bounded (point : IntegerJacobianArithmetic.Point) :
    P256TableRaw.IntegerBound (encodePoint point) :=
  ⟨encode_raw_bound point.x, encode_raw_bound point.y, encode_raw_bound point.z⟩

theorem encode_point_import (point : IntegerJacobianArithmetic.Point) :
    P256ScalarGroupPrimitives.imported (F := Field) (encodePoint point) =
      JacobianBatchDecode.importPoint prime point := by
  apply SchoofProjective.Point.ext
  all_goals simp only [P256ScalarGroupPrimitives.imported, P256DoubleGeometry.projective,
    P256DoubleField.decoded, encodePoint, JacobianBatchDecode.importPoint, encode_decodes]

theorem raw_point_represents (multiplier : Nat) (within : multiplier < order) :
    P256ScalarGroupPrimitives.Rep (coefficient : Field) (rawPoint multiplier)
      ((multiplier : Int) • generator) := by
  change SchoofProjective.affine (P256ScalarGroupPrimitives.imported (F := Field)
    (encodePoint (P256SignedPublicCheck.manualOutput multiplier))) = _
  rw [encode_point_import, P256SignedPublicCheck.manual_output_represents multiplier within]
  simp only [natCast_zsmul]

def probe (multiplier : Nat) (within : multiplier < order) :
    P256ObservationCertificate.Probe (coefficient : Field) generator :=
  ⟨rawPoint multiplier, encode_point_bounded _, multiplier, raw_point_represents multiplier within⟩

theorem probe_multiplier (multiplier : Nat) (within : multiplier < order) :
    (probe multiplier within).multiplier = multiplier := rfl

theorem probe_input (multiplier : Nat) (within : multiplier < order) :
    (probe multiplier within).input = rawPoint multiplier := rfl

theorem raw_input_is_bounded_for_every_seed (multiplier : Nat) :
    P256TableRaw.IntegerBound (rawPoint multiplier) := encode_point_bounded _

def validSeed (seed : Nat) : Bool := decide (0 < seed ∧ seed < order)

theorem valid_seed_iff (seed : Nat) : validSeed seed = true ↔ 0 < seed ∧ seed < order := by
  simp only [validSeed, decide_eq_true_eq]

theorem zero_seed_rejected : validSeed 0 = false := by simp [validSeed]

theorem oversized_seed_rejected (seed : Nat) (outside : order ≤ seed) : validSeed seed = false := by
  simp only [validSeed, decide_eq_false_iff_not, not_and]
  intro _ within
  omega

end Cryptopals.P256KnownLogProposal
