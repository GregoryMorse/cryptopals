import SchoofPsi19ScanData
import SchoofPsi19FastPair

namespace Cryptopals.SchoofPsi19ScanCross4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19ScanData
open Cryptopals.SchoofPsi19FastPair (pairMul)

theorem x_left : pairMul totalX rhsZSquared = xLeft := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19ScanCross4
