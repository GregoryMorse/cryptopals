import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceCandidateS1H3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceData.candidateS1 Cryptopals.SchoofPsi11SourceData.candidateH3 = Cryptopals.SchoofPsi11SourceData.candidateS1H3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceCandidateS1H3
