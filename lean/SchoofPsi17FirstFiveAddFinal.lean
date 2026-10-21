import SchoofPsi17FirstFiveAddStep0
import SchoofPsi17FirstFiveAddStep1
import SchoofPsi17FirstFiveAddStep2
import SchoofPsi17FirstFiveAddStep3
import SchoofPsi17FirstFiveAddStep4
import SchoofPsi17FirstFiveAddStep5
import SchoofPsi17FirstFiveAddStep6
import SchoofPsi17FirstFiveAddStep7
import SchoofPsi17FirstFiveAddStep8
import SchoofPsi17FirstFiveAddStep9
import SchoofPsi17FirstFiveAddStep10
import SchoofPsi17FirstFiveAddStep11
import SchoofPsi17FirstFiveAddStep12
import SchoofPsi17FirstFiveAddStep13
import SchoofPsi17FirstFiveAddStep14
import SchoofPsi17FirstFiveAddStep15
import SchoofPsi17FirstFiveAddStep16
import SchoofPsi17FirstFiveAddStep17
import SchoofPsi17FirstFiveAddStep18
import SchoofPsi17FirstFiveAddStep19
import SchoofPsi17FirstFiveAddStep20
import SchoofPsi17FirstFiveAddStep21
import SchoofPsi17FirstFiveAddStep22

/-! The checked primitive operations compose to the proposed point. -/
namespace Cryptopals.SchoofPsi17FirstFiveAddFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FirstFiveAddData

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi17JacobianSource.first Cryptopals.SchoofPsi17ScalarData.firstFour =
    Cryptopals.SchoofPsi17ScalarData.firstFive := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi17FirstFiveAddStep0.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep1.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep2.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep3.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep4.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep5.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep6.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep7.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep8.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep9.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep10.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep11.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep12.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep13.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep14.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep15.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep16.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep17.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep18.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep19.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep20.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep21.checked,
    Cryptopals.SchoofPsi17FirstFiveAddStep22.checked]
  rfl

end Cryptopals.SchoofPsi17FirstFiveAddFinal
