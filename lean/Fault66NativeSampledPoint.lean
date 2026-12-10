import Fault66NativeCandidatePoint
import Fault66DirectSampledTrace

set_option autoImplicit false
set_option Elab.async false

/-! A successful reserved raw table chooses the exact scalar and group
point produced by the hosts' low-bit-first scalar loop. This does not yet
identify which indexed slot a native sequential stream visits. -/
namespace Cryptopals.Fault66NativeSampledPoint

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66NativeScalarLoop
open Cryptopals.Fault66NativeCandidatePoint

abbrev Raw := Fin (2 * 2 ^ 124)
abbrev RawTable := Fin 256 → Raw

theorem first_accepted_raw_point_eq_host (table : RawTable)
    (raw : Raw) (found : chosenRaw table = some raw) :
    binaryScale challenge60BasePoint (raw.val + 1) =
      scalarPoint (sampledKey table) := by
  have scalar := sampled_scalar_matches_first_good table raw found
  rw [← scalar]
  exact native_candidate_eq_scalar_point (sampledKey table)

end Cryptopals.Fault66NativeSampledPoint
