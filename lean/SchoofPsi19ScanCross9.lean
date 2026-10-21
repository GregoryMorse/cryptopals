import SchoofPsi19ScanData
import SchoofPsi19FastPair

namespace Cryptopals.SchoofPsi19ScanCross9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19ScanData
open Cryptopals.SchoofPsi19FastPair (pairMul)

theorem y_agrees : yLeft = yRight := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19ScanCross9
