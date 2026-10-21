import SchoofPsi11SourceCandidateZ1Sq
import SchoofPsi11SourceCandidateZ2Sq
import SchoofPsi11SourceCandidateZ1Cube
import SchoofPsi11SourceCandidateZ2Cube
import SchoofPsi11SourceCandidateU1
import SchoofPsi11SourceCandidateU2
import SchoofPsi11SourceCandidateS1
import SchoofPsi11SourceCandidateS2
import SchoofPsi11SourceCandidateH
import SchoofPsi11SourceCandidateR
import SchoofPsi11SourceCandidateH2
import SchoofPsi11SourceCandidateH3
import SchoofPsi11SourceCandidateU1H2
import SchoofPsi11SourceCandidateRR
import SchoofPsi11SourceCandidateRRMinusH3
import SchoofPsi11SourceCandidateTwoU1H2
import SchoofPsi11SourceCandidateX3
import SchoofPsi11SourceCandidateU1H2MinusX3
import SchoofPsi11SourceCandidateRTimes
import SchoofPsi11SourceCandidateS1H3
import SchoofPsi11SourceCandidateY3
import SchoofPsi11SourceCandidateHZ1
import SchoofPsi11SourceCandidateZ3

namespace Cryptopals.SchoofPsi11SourceCandidateAdd

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceData

theorem source_add_checked :
    sourceAddDistinct first firstDoubled =
      ⟨candidateX3, candidateY3, candidateZ3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi11SourceCandidateZ1Sq.checked,
    Cryptopals.SchoofPsi11SourceCandidateZ2Sq.checked,
    Cryptopals.SchoofPsi11SourceCandidateZ1Cube.checked,
    Cryptopals.SchoofPsi11SourceCandidateZ2Cube.checked,
    Cryptopals.SchoofPsi11SourceCandidateU1.checked,
    Cryptopals.SchoofPsi11SourceCandidateU2.checked,
    Cryptopals.SchoofPsi11SourceCandidateS1.checked,
    Cryptopals.SchoofPsi11SourceCandidateS2.checked,
    Cryptopals.SchoofPsi11SourceCandidateH.checked,
    Cryptopals.SchoofPsi11SourceCandidateR.checked,
    Cryptopals.SchoofPsi11SourceCandidateH2.checked,
    Cryptopals.SchoofPsi11SourceCandidateH3.checked,
    Cryptopals.SchoofPsi11SourceCandidateU1H2.checked,
    Cryptopals.SchoofPsi11SourceCandidateRR.checked,
    Cryptopals.SchoofPsi11SourceCandidateRRMinusH3.checked,
    Cryptopals.SchoofPsi11SourceCandidateTwoU1H2.checked,
    Cryptopals.SchoofPsi11SourceCandidateX3.checked,
    Cryptopals.SchoofPsi11SourceCandidateU1H2MinusX3.checked,
    Cryptopals.SchoofPsi11SourceCandidateRTimes.checked,
    Cryptopals.SchoofPsi11SourceCandidateS1H3.checked,
    Cryptopals.SchoofPsi11SourceCandidateY3.checked,
    Cryptopals.SchoofPsi11SourceCandidateHZ1.checked,
    Cryptopals.SchoofPsi11SourceCandidateZ3.checked]
  rfl

theorem matches_scan :
    sourceAddDistinct first firstDoubled = candidate := by
  rw [source_add_checked]
  rfl

end Cryptopals.SchoofPsi11SourceCandidateAdd
