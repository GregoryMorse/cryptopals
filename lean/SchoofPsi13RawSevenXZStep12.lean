import SchoofPsi13RawSource
import SchoofPsi13RawSevenXZData

namespace Cryptopals.SchoofPsi13RawSevenXZStep12
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (three four)
open Cryptopals.SchoofPsi13RawSevenXZData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairMul u1 h2 = u1h2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13RawSevenXZStep12
