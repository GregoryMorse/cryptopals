import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceCandidateU2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.firstDoubled.x Cryptopals.SchoofPsi11SourceData.candidateZ1Sq = Cryptopals.SchoofPsi11SourceData.candidateU2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceCandidateU2
