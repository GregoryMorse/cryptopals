import SchoofPsi17FirstTwoDoubleStep0
import SchoofPsi17FirstTwoDoubleStep1
import SchoofPsi17FirstTwoDoubleStep2
import SchoofPsi17FirstTwoDoubleStep3
import SchoofPsi17FirstTwoDoubleStep4
import SchoofPsi17FirstTwoDoubleStep5
import SchoofPsi17FirstTwoDoubleStep6
import SchoofPsi17FirstTwoDoubleStep7
import SchoofPsi17FirstTwoDoubleStep8
import SchoofPsi17FirstTwoDoubleStep9
import SchoofPsi17FirstTwoDoubleStep10
import SchoofPsi17FirstTwoDoubleStep11
import SchoofPsi17FirstTwoDoubleStep12
import SchoofPsi17FirstTwoDoubleStep13
import SchoofPsi17FirstTwoDoubleStep14
import SchoofPsi17FirstTwoDoubleStep15
import SchoofPsi17FirstTwoDoubleStep16
import SchoofPsi17FirstTwoDoubleStep17
import SchoofPsi17FirstTwoDoubleStep18

/-! Every primitive source operation is checked before composition. -/
namespace Cryptopals.SchoofPsi17FirstTwoDoubleFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FirstTwoDoubleData

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi17ScalarData.firstTwo =
    Cryptopals.SchoofPsi17ScalarData.firstFour := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi17FirstTwoDoubleStep0.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep1.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep2.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep3.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep4.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep5.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep6.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep7.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep8.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep9.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep10.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep11.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep12.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep13.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep14.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep15.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep16.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep17.checked,
    Cryptopals.SchoofPsi17FirstTwoDoubleStep18.checked]
  rfl

end Cryptopals.SchoofPsi17FirstTwoDoubleFinal
