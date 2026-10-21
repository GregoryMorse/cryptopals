import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceCandidateH2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceData.candidateH Cryptopals.SchoofPsi11SourceData.candidateH = Cryptopals.SchoofPsi11SourceData.candidateH2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceCandidateH2
