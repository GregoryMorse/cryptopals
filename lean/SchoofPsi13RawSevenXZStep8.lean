import SchoofPsi13RawSource
import SchoofPsi13RawSevenXZData

namespace Cryptopals.SchoofPsi13RawSevenXZStep8
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (three four)
open Cryptopals.SchoofPsi13RawSevenXZData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairSub u2 u1 = h := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13RawSevenXZStep8
