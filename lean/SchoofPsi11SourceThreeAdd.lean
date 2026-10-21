import SchoofPsi11SourceThreeZ1Sq
import SchoofPsi11SourceThreeZ2Sq
import SchoofPsi11SourceThreeZ1Cube
import SchoofPsi11SourceThreeZ2Cube
import SchoofPsi11SourceThreeU1
import SchoofPsi11SourceThreeU2
import SchoofPsi11SourceThreeS1
import SchoofPsi11SourceThreeS2
import SchoofPsi11SourceThreeH
import SchoofPsi11SourceThreeR
import SchoofPsi11SourceThreeH2
import SchoofPsi11SourceThreeH3
import SchoofPsi11SourceThreeU1H2
import SchoofPsi11SourceThreeRR
import SchoofPsi11SourceThreeRRMinusH3
import SchoofPsi11SourceThreeTwoU1H2
import SchoofPsi11SourceThreeX3
import SchoofPsi11SourceThreeU1H2MinusX3
import SchoofPsi11SourceThreeRTimes
import SchoofPsi11SourceThreeS1H3
import SchoofPsi11SourceThreeY3
import SchoofPsi11SourceThreeHZ1
import SchoofPsi11SourceThreeZ3

namespace Cryptopals.SchoofPsi11SourceThreeAdd

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceThreeData

theorem source_add_checked :
    sourceAddDistinct origin two =
      ⟨threeX3, threeY3, threeZ3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi11SourceThreeZ1Sq.checked,
    Cryptopals.SchoofPsi11SourceThreeZ2Sq.checked,
    Cryptopals.SchoofPsi11SourceThreeZ1Cube.checked,
    Cryptopals.SchoofPsi11SourceThreeZ2Cube.checked,
    Cryptopals.SchoofPsi11SourceThreeU1.checked,
    Cryptopals.SchoofPsi11SourceThreeU2.checked,
    Cryptopals.SchoofPsi11SourceThreeS1.checked,
    Cryptopals.SchoofPsi11SourceThreeS2.checked,
    Cryptopals.SchoofPsi11SourceThreeH.checked,
    Cryptopals.SchoofPsi11SourceThreeR.checked,
    Cryptopals.SchoofPsi11SourceThreeH2.checked,
    Cryptopals.SchoofPsi11SourceThreeH3.checked,
    Cryptopals.SchoofPsi11SourceThreeU1H2.checked,
    Cryptopals.SchoofPsi11SourceThreeRR.checked,
    Cryptopals.SchoofPsi11SourceThreeRRMinusH3.checked,
    Cryptopals.SchoofPsi11SourceThreeTwoU1H2.checked,
    Cryptopals.SchoofPsi11SourceThreeX3.checked,
    Cryptopals.SchoofPsi11SourceThreeU1H2MinusX3.checked,
    Cryptopals.SchoofPsi11SourceThreeRTimes.checked,
    Cryptopals.SchoofPsi11SourceThreeS1H3.checked,
    Cryptopals.SchoofPsi11SourceThreeY3.checked,
    Cryptopals.SchoofPsi11SourceThreeHZ1.checked,
    Cryptopals.SchoofPsi11SourceThreeZ3.checked]
  rfl

theorem matches_scan :
    sourceAddDistinct origin two = three := by
  rw [source_add_checked]
  rfl

end Cryptopals.SchoofPsi11SourceThreeAdd
