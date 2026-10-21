import SchoofPsi13RawSource

namespace Cryptopals.SchoofPsi13RawScalarTwo
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (two)
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : sourceDouble curveA origin = two := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.SchoofPsi13RawScalarTwo
