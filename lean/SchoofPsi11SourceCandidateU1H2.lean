import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceCandidateU1H2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceData.candidateU1 Cryptopals.SchoofPsi11SourceData.candidateH2 = Cryptopals.SchoofPsi11SourceData.candidateU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceCandidateU1H2
