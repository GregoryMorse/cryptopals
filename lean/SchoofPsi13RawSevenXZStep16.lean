import SchoofPsi13RawSource
import SchoofPsi13RawSevenXZData

namespace Cryptopals.SchoofPsi13RawSevenXZStep16
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (three four)
open Cryptopals.SchoofPsi13RawSevenXZData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairSub rrMinusH3 twoU1H2 = x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13RawSevenXZStep16
