import SchoofPsi11ScanData
import SchoofPsi11FastPair

namespace Cryptopals.SchoofPsi11ScanYLeft
set_option maxRecDepth 8192
set_option maxHeartbeats 0
open Cryptopals.SchoofPsi11ScanData

theorem constant_checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      targetY.timesY candidateZCubed.timesY = yLeftYY := by
  decide +kernel

end Cryptopals.SchoofPsi11ScanYLeft
