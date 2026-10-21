import SchoofPsi11ScanData
import SchoofPsi11FastPair

namespace Cryptopals.SchoofPsi11ScanXLeft
set_option maxRecDepth 8192
set_option maxHeartbeats 0
open Cryptopals.SchoofPsi11ScanData

theorem checked :
    Cryptopals.SchoofPsi11FastPair.pairMul targetX candidateZSquared =
      xLeft := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11ScanXLeft
