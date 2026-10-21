import SchoofPsi17FirstDoubleStep0
import SchoofPsi17FirstDoubleStep1
import SchoofPsi17FirstDoubleStep2
import SchoofPsi17FirstDoubleStep3
import SchoofPsi17FirstDoubleStep4
import SchoofPsi17FirstDoubleStep5
import SchoofPsi17FirstDoubleStep6
import SchoofPsi17FirstDoubleStep7
import SchoofPsi17FirstDoubleStep8
import SchoofPsi17FirstDoubleStep9
import SchoofPsi17FirstDoubleStep10
import SchoofPsi17FirstDoubleStep11
import SchoofPsi17FirstDoubleStep12
import SchoofPsi17FirstDoubleStep13
import SchoofPsi17FirstDoubleStep14
import SchoofPsi17FirstDoubleStep15
import SchoofPsi17FirstDoubleStep16
import SchoofPsi17FirstDoubleStep17
import SchoofPsi17FirstDoubleStep18

/-! Every primitive source operation is checked before composition. -/
namespace Cryptopals.SchoofPsi17FirstDoubleFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FirstDoubleData

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi17JacobianSource.first =
    Cryptopals.SchoofPsi17ScalarData.firstTwo := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi17FirstDoubleStep0.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep1.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep2.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep3.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep4.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep5.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep6.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep7.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep8.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep9.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep10.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep11.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep12.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep13.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep14.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep15.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep16.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep17.checked,
    Cryptopals.SchoofPsi17FirstDoubleStep18.checked]
  rfl

end Cryptopals.SchoofPsi17FirstDoubleFinal
