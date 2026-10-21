import SchoofPsi17FourDoubleStep0
import SchoofPsi17FourDoubleStep1
import SchoofPsi17FourDoubleStep2
import SchoofPsi17FourDoubleStep3
import SchoofPsi17FourDoubleStep4
import SchoofPsi17FourDoubleStep5
import SchoofPsi17FourDoubleStep6
import SchoofPsi17FourDoubleStep7
import SchoofPsi17FourDoubleStep8
import SchoofPsi17FourDoubleStep9
import SchoofPsi17FourDoubleStep10
import SchoofPsi17FourDoubleStep11
import SchoofPsi17FourDoubleStep12
import SchoofPsi17FourDoubleStep13
import SchoofPsi17FourDoubleStep14
import SchoofPsi17FourDoubleStep15
import SchoofPsi17FourDoubleStep16
import SchoofPsi17FourDoubleStep17
import SchoofPsi17FourDoubleStep18

/-! Every primitive source operation is checked before composition. -/
namespace Cryptopals.SchoofPsi17FourDoubleFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FourDoubleData

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi17ScalarData.four =
    Cryptopals.SchoofPsi17ScalarData.eight := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi17FourDoubleStep0.checked,
    Cryptopals.SchoofPsi17FourDoubleStep1.checked,
    Cryptopals.SchoofPsi17FourDoubleStep2.checked,
    Cryptopals.SchoofPsi17FourDoubleStep3.checked,
    Cryptopals.SchoofPsi17FourDoubleStep4.checked,
    Cryptopals.SchoofPsi17FourDoubleStep5.checked,
    Cryptopals.SchoofPsi17FourDoubleStep6.checked,
    Cryptopals.SchoofPsi17FourDoubleStep7.checked,
    Cryptopals.SchoofPsi17FourDoubleStep8.checked,
    Cryptopals.SchoofPsi17FourDoubleStep9.checked,
    Cryptopals.SchoofPsi17FourDoubleStep10.checked,
    Cryptopals.SchoofPsi17FourDoubleStep11.checked,
    Cryptopals.SchoofPsi17FourDoubleStep12.checked,
    Cryptopals.SchoofPsi17FourDoubleStep13.checked,
    Cryptopals.SchoofPsi17FourDoubleStep14.checked,
    Cryptopals.SchoofPsi17FourDoubleStep15.checked,
    Cryptopals.SchoofPsi17FourDoubleStep16.checked,
    Cryptopals.SchoofPsi17FourDoubleStep17.checked,
    Cryptopals.SchoofPsi17FourDoubleStep18.checked]
  rfl

end Cryptopals.SchoofPsi17FourDoubleFinal
