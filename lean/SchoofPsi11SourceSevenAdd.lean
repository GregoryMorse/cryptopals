import SchoofPsi11SourceSevenZ1Sq
import SchoofPsi11SourceSevenZ2Sq
import SchoofPsi11SourceSevenZ1Cube
import SchoofPsi11SourceSevenZ2Cube
import SchoofPsi11SourceSevenU1
import SchoofPsi11SourceSevenU2
import SchoofPsi11SourceSevenS1
import SchoofPsi11SourceSevenS2
import SchoofPsi11SourceSevenH
import SchoofPsi11SourceSevenR
import SchoofPsi11SourceSevenH2
import SchoofPsi11SourceSevenH3
import SchoofPsi11SourceSevenU1H2
import SchoofPsi11SourceSevenRR
import SchoofPsi11SourceSevenRRMinusH3
import SchoofPsi11SourceSevenTwoU1H2
import SchoofPsi11SourceSevenX3
import SchoofPsi11SourceSevenU1H2MinusX3
import SchoofPsi11SourceSevenRTimes
import SchoofPsi11SourceSevenS1H3
import SchoofPsi11SourceSevenY3
import SchoofPsi11SourceSevenHZ1
import SchoofPsi11SourceSevenZ3

namespace Cryptopals.SchoofPsi11SourceSevenAdd

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceSevenData

theorem source_add_checked :
    sourceAddDistinct three four =
      ⟨sevenX3, sevenY3, sevenZ3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi11SourceSevenZ1Sq.checked,
    Cryptopals.SchoofPsi11SourceSevenZ2Sq.checked,
    Cryptopals.SchoofPsi11SourceSevenZ1Cube.checked,
    Cryptopals.SchoofPsi11SourceSevenZ2Cube.checked,
    Cryptopals.SchoofPsi11SourceSevenU1.checked,
    Cryptopals.SchoofPsi11SourceSevenU2.checked,
    Cryptopals.SchoofPsi11SourceSevenS1.checked,
    Cryptopals.SchoofPsi11SourceSevenS2.checked,
    Cryptopals.SchoofPsi11SourceSevenH.checked,
    Cryptopals.SchoofPsi11SourceSevenR.checked,
    Cryptopals.SchoofPsi11SourceSevenH2.checked,
    Cryptopals.SchoofPsi11SourceSevenH3.checked,
    Cryptopals.SchoofPsi11SourceSevenU1H2.checked,
    Cryptopals.SchoofPsi11SourceSevenRR.checked,
    Cryptopals.SchoofPsi11SourceSevenRRMinusH3.checked,
    Cryptopals.SchoofPsi11SourceSevenTwoU1H2.checked,
    Cryptopals.SchoofPsi11SourceSevenX3.checked,
    Cryptopals.SchoofPsi11SourceSevenU1H2MinusX3.checked,
    Cryptopals.SchoofPsi11SourceSevenRTimes.checked,
    Cryptopals.SchoofPsi11SourceSevenS1H3.checked,
    Cryptopals.SchoofPsi11SourceSevenY3.checked,
    Cryptopals.SchoofPsi11SourceSevenHZ1.checked,
    Cryptopals.SchoofPsi11SourceSevenZ3.checked]
  rfl

theorem matches_scan :
    sourceAddDistinct three four = seven := by
  rw [source_add_checked]
  rfl

end Cryptopals.SchoofPsi11SourceSevenAdd
