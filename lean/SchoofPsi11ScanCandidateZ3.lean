import SchoofPsi11ScanData
import SchoofPsi11FastPair

namespace Cryptopals.SchoofPsi11ScanCandidateZ3
set_option maxRecDepth 8192
set_option maxHeartbeats 0
open Cryptopals.SchoofPsi11ScanData

theorem checked :
    Cryptopals.SchoofPsi11FastPair.pairMul candidateZ candidateZSquared =
      candidateZCubed := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11ScanCandidateZ3
