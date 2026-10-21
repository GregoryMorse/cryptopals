import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceCandidateY3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceData.candidateRTimes Cryptopals.SchoofPsi11SourceData.candidateS1H3 = Cryptopals.SchoofPsi11SourceData.candidateY3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceCandidateY3
