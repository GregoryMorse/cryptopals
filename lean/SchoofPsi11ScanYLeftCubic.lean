import SchoofPsi11ScanData
import SchoofPsi11FastPair

namespace Cryptopals.SchoofPsi11ScanYLeftCubic
set_option maxRecDepth 8192
set_option maxHeartbeats 0
open Cryptopals.SchoofPsi11ScanData

theorem checked :
    Cryptopals.SchoofPsi11FastProof.mulMod
      yLeftYY Cryptopals.SchoofPsi11FastPair.cubic = yLeft.constant := by
  decide +kernel

end Cryptopals.SchoofPsi11ScanYLeftCubic
