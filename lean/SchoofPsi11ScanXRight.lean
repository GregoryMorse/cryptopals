import SchoofPsi11ScanData
import SchoofPsi11FastPair

namespace Cryptopals.SchoofPsi11ScanXRight
set_option maxRecDepth 8192
set_option maxHeartbeats 0
open Cryptopals.SchoofPsi11ScanData

theorem checked :
    Cryptopals.SchoofPsi11FastPair.pairMul candidateX targetZSquared =
      xRight := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11ScanXRight
