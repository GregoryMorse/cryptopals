import SchoofPsi11SourceTargetZ1Sq
import SchoofPsi11SourceTargetZ2Sq
import SchoofPsi11SourceTargetZ1Cube
import SchoofPsi11SourceTargetZ2Cube
import SchoofPsi11SourceTargetU1
import SchoofPsi11SourceTargetU2
import SchoofPsi11SourceTargetS1
import SchoofPsi11SourceTargetS2
import SchoofPsi11SourceTargetH
import SchoofPsi11SourceTargetR
import SchoofPsi11SourceTargetH2
import SchoofPsi11SourceTargetH3
import SchoofPsi11SourceTargetU1H2
import SchoofPsi11SourceTargetRR
import SchoofPsi11SourceTargetRRMinusH3
import SchoofPsi11SourceTargetTwoU1H2
import SchoofPsi11SourceTargetX3
import SchoofPsi11SourceTargetU1H2MinusX3
import SchoofPsi11SourceTargetRTimes
import SchoofPsi11SourceTargetS1H3
import SchoofPsi11SourceTargetY3
import SchoofPsi11SourceTargetHZ1
import SchoofPsi11SourceTargetZ3

namespace Cryptopals.SchoofPsi11SourceTargetAdd

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceTargetData

theorem source_add_checked :
    sourceAddDistinct second seven =
      ⟨targetX3, targetY3, targetZ3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi11SourceTargetZ1Sq.checked,
    Cryptopals.SchoofPsi11SourceTargetZ2Sq.checked,
    Cryptopals.SchoofPsi11SourceTargetZ1Cube.checked,
    Cryptopals.SchoofPsi11SourceTargetZ2Cube.checked,
    Cryptopals.SchoofPsi11SourceTargetU1.checked,
    Cryptopals.SchoofPsi11SourceTargetU2.checked,
    Cryptopals.SchoofPsi11SourceTargetS1.checked,
    Cryptopals.SchoofPsi11SourceTargetS2.checked,
    Cryptopals.SchoofPsi11SourceTargetH.checked,
    Cryptopals.SchoofPsi11SourceTargetR.checked,
    Cryptopals.SchoofPsi11SourceTargetH2.checked,
    Cryptopals.SchoofPsi11SourceTargetH3.checked,
    Cryptopals.SchoofPsi11SourceTargetU1H2.checked,
    Cryptopals.SchoofPsi11SourceTargetRR.checked,
    Cryptopals.SchoofPsi11SourceTargetRRMinusH3.checked,
    Cryptopals.SchoofPsi11SourceTargetTwoU1H2.checked,
    Cryptopals.SchoofPsi11SourceTargetX3.checked,
    Cryptopals.SchoofPsi11SourceTargetU1H2MinusX3.checked,
    Cryptopals.SchoofPsi11SourceTargetRTimes.checked,
    Cryptopals.SchoofPsi11SourceTargetS1H3.checked,
    Cryptopals.SchoofPsi11SourceTargetY3.checked,
    Cryptopals.SchoofPsi11SourceTargetHZ1.checked,
    Cryptopals.SchoofPsi11SourceTargetZ3.checked]
  rfl

theorem matches_scan :
    sourceAddDistinct second seven = target := by
  rw [source_add_checked]
  rfl

end Cryptopals.SchoofPsi11SourceTargetAdd
