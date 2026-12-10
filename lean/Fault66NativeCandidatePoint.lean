import Fault66NativeScalarLoop
import Fault66CurveInputInjective

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the hosts' low-bit-first scalar loop to the certified
Challenge 66 base point. Every admitted sampled key is in `[1, order)`, so
the native infinity exception is unreachable on this route. -/
namespace Cryptopals.Fault66NativeCandidatePoint

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66NativeScalarLoop

theorem native_candidate_eq_scalar_point (key : Fin (challenge60Order - 1)) :
    binaryScale challenge60BasePoint (key.val + 1) =
      scalarPoint key := by
  rw [binary_scale_meaning]
  rfl

theorem native_candidate_nonzero (key : Fin (challenge60Order - 1)) :
    binaryScale challenge60BasePoint (key.val + 1) ≠ 0 := by
  rw [native_candidate_eq_scalar_point]
  intro empty
  have divides : challenge60Order ∣ key.val + 1 := by
    have baseEmpty : (key.val + 1) • challenge60BasePoint = 0 := by
      simpa only [scalarPoint] using empty
    have orderDiv : addOrderOf challenge60BasePoint ∣ key.val + 1 :=
      (addOrderOf_dvd_iff_nsmul_eq_zero).2 baseEmpty
    simpa only [challenge60_base_exact_order] using orderDiv
  have lower : 0 < key.val + 1 := by omega
  have upper : key.val + 1 < challenge60Order := by
    have keyBound := key.isLt
    omega
  have impossible := Nat.le_of_dvd lower divides
  omega

end Cryptopals.Fault66NativeCandidatePoint
