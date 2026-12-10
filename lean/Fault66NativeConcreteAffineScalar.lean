import Fault66NativeAffineScalar
import Fault66NativeCandidatePoint

set_option autoImplicit false
set_option Elab.async false

/-! The raw-coordinate affine program and the certified Challenge 66 base
point have the same encoded result, with no infinity result for an admitted
sampled key. The host integer/modular-inverse implementation remains a source
correspondence obligation. -/
namespace Cryptopals.Fault66NativeConcreteAffineScalar

open Cryptopals.AffinePointArithmetic
open Cryptopals.Fault66NativeAffineScalar
open Cryptopals.Fault66NativeCandidatePoint
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.ConcreteCurve

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
abbrev curveA : F := (-95051 : Int)
abbrev curveB : F := 11279326

theorem raw_candidate_eq_encoded_scalar
    (key : Fin (challenge60Order - 1)) :
    rawScale curveA (encode challenge60BasePoint) (key.val + 1) =
      encode (scalarPoint key) := by
  change rawScale curveA (encode challenge60BasePoint) (key.val + 1) =
    encode ((key.val + 1) • challenge60BasePoint)
  exact raw_scale_eq_group curveA curveB challenge60BasePoint (key.val + 1)

theorem raw_candidate_finite (key : Fin (challenge60Order - 1)) :
    rawScale curveA (encode challenge60BasePoint) (key.val + 1) ≠ none := by
  rw [raw_candidate_eq_encoded_scalar]
  intro empty
  have groupNonzero : scalarPoint key ≠ 0 := by
    intro zero
    exact native_candidate_nonzero key
      ((native_candidate_eq_scalar_point key).trans zero)
  have encoded : encode (scalarPoint key) = encode (0 : Point) := by
    change encode (scalarPoint key) = none
    exact empty
  exact groupNonzero (encode_injective curveA curveB encoded)

end Cryptopals.Fault66NativeConcreteAffineScalar
