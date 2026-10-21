import SchoofPsi13RawSource

namespace Cryptopals.SchoofPsi13RawScalarFour
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (two three four)
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : sourceDouble curveA two = four := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.SchoofPsi13RawScalarFour
