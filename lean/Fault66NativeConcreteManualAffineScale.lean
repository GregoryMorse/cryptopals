import Fault66NativeManualAffineScale
import Fault66NativeConcreteAffineScalar
import Fault66CurveAdditionWork

set_option autoImplicit false
set_option Elab.async false

/-! The exact certified Challenge 66 candidate takes the manual Euclidean
inverse path through every affine add and double. It cannot fail inversion
or return the infinity sentinel on an admitted sampled scalar. -/
namespace Cryptopals.Fault66NativeConcreteManualAffineScale

open Cryptopals.AffinePointArithmetic
open Cryptopals.Fault66NativeManualAffineScale
open Cryptopals.Fault66NativeConcreteAffineScalar
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.ConcreteCurve

abbrev prime : Nat := Cryptopals.Fault66CurveAdditionWork.field
abbrev curveA : ZMod prime := (-95051 : Int)
abbrev curveB : ZMod prime := 11279326

theorem source_candidate_ok (key : Fin (challenge60Order - 1)) :
    sourceScale prime curveA (encode challenge60BasePoint) (key.val + 1) =
      .ok (encode (scalarPoint key)) := by
  change sourceScale prime curveA (encode challenge60BasePoint) (key.val + 1) =
    .ok (encode ((key.val + 1) • challenge60BasePoint))
  exact source_scale_eq_group prime curveA curveB challenge60BasePoint
    (key.val + 1)

theorem source_candidate_finite (key : Fin (challenge60Order - 1)) :
    ∃ coordinates : ZMod prime × ZMod prime,
      sourceScale prime curveA (encode challenge60BasePoint)
        (key.val + 1) = .ok (some coordinates) := by
  have finite : encode (scalarPoint key) ≠ none := by
    simpa only [raw_candidate_eq_encoded_scalar] using
      raw_candidate_finite key
  cases encoded : encode (scalarPoint key) with
  | none => exact False.elim (finite encoded)
  | some coordinates =>
      exact ⟨coordinates,
        (source_candidate_ok key).trans (congrArg Except.ok encoded)⟩

end Cryptopals.Fault66NativeConcreteManualAffineScale
