import SchoofPsi17FirstFourDoubleStep0
import SchoofPsi17FirstFourDoubleStep1
import SchoofPsi17FirstFourDoubleStep2
import SchoofPsi17FirstFourDoubleStep3
import SchoofPsi17FirstFourDoubleStep4
import SchoofPsi17FirstFourDoubleStep5
import SchoofPsi17FirstFourDoubleStep6
import SchoofPsi17FirstFourDoubleStep7
import SchoofPsi17FirstFourDoubleStep8
import SchoofPsi17FirstFourDoubleStep9
import SchoofPsi17FirstFourDoubleStep10
import SchoofPsi17FirstFourDoubleStep11
import SchoofPsi17FirstFourDoubleStep12
import SchoofPsi17FirstFourDoubleStep13
import SchoofPsi17FirstFourDoubleStep14
import SchoofPsi17FirstFourDoubleStep15
import SchoofPsi17FirstFourDoubleStep16
import SchoofPsi17FirstFourDoubleStep17
import SchoofPsi17FirstFourDoubleStep18

/-! Every primitive source operation is checked before composition. -/
namespace Cryptopals.SchoofPsi17FirstFourDoubleFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FirstFourDoubleData

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi17ScalarData.firstFour =
    Cryptopals.SchoofPsi17ScalarData.firstEight := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi17FirstFourDoubleStep0.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep1.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep2.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep3.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep4.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep5.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep6.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep7.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep8.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep9.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep10.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep11.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep12.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep13.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep14.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep15.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep16.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep17.checked,
    Cryptopals.SchoofPsi17FirstFourDoubleStep18.checked]
  rfl

end Cryptopals.SchoofPsi17FirstFourDoubleFinal
