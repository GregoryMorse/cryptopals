import SchoofPsi19ScanData
import SchoofPsi19FastPair

namespace Cryptopals.SchoofPsi19ScanCross0
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19ScanData
open Cryptopals.SchoofPsi19FastPair (pairMul)

theorem total_z_squared : pairMul totalZ totalZ = totalZSquared := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19ScanCross0
