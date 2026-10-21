import SchoofPsi17FirstThirteenAddStep0
import SchoofPsi17FirstThirteenAddStep1
import SchoofPsi17FirstThirteenAddStep2
import SchoofPsi17FirstThirteenAddStep3
import SchoofPsi17FirstThirteenAddStep4
import SchoofPsi17FirstThirteenAddStep5
import SchoofPsi17FirstThirteenAddStep6
import SchoofPsi17FirstThirteenAddStep7
import SchoofPsi17FirstThirteenAddStep8
import SchoofPsi17FirstThirteenAddStep9
import SchoofPsi17FirstThirteenAddStep10
import SchoofPsi17FirstThirteenAddStep11
import SchoofPsi17FirstThirteenAddStep12
import SchoofPsi17FirstThirteenAddStep13
import SchoofPsi17FirstThirteenAddStep14
import SchoofPsi17FirstThirteenAddStep15
import SchoofPsi17FirstThirteenAddStep16
import SchoofPsi17FirstThirteenAddStep17
import SchoofPsi17FirstThirteenAddStep18
import SchoofPsi17FirstThirteenAddStep19
import SchoofPsi17FirstThirteenAddStep20
import SchoofPsi17FirstThirteenAddStep21
import SchoofPsi17FirstThirteenAddStep22

/-! The checked primitive operations compose to the proposed point. -/
namespace Cryptopals.SchoofPsi17FirstThirteenAddFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17FirstThirteenAddData

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi17ScalarData.firstFive Cryptopals.SchoofPsi17ScalarData.firstEight =
    Cryptopals.SchoofPsi17ScalarData.firstThirteen := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi17FirstThirteenAddStep0.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep1.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep2.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep3.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep4.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep5.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep6.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep7.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep8.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep9.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep10.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep11.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep12.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep13.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep14.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep15.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep16.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep17.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep18.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep19.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep20.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep21.checked,
    Cryptopals.SchoofPsi17FirstThirteenAddStep22.checked]
  rfl

end Cryptopals.SchoofPsi17FirstThirteenAddFinal
