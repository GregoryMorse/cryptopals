import SchoofPsi13JacobianSource
import SchoofPsi13ScalarData
import SchoofPsi13ScalarSevenAddData

namespace Cryptopals.SchoofPsi13ScalarSevenAddStep16
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13ScalarSevenAddData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairSub rrMinusH3 twoU1H2 = x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13ScalarSevenAddStep16
