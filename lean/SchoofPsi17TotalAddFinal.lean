import SchoofPsi17TotalAddStep0
import SchoofPsi17TotalAddStep1
import SchoofPsi17TotalAddStep2
import SchoofPsi17TotalAddStep3
import SchoofPsi17TotalAddStep4
import SchoofPsi17TotalAddStep5
import SchoofPsi17TotalAddStep6
import SchoofPsi17TotalAddStep7
import SchoofPsi17TotalAddStep8
import SchoofPsi17TotalAddStep9
import SchoofPsi17TotalAddStep10
import SchoofPsi17TotalAddStep11
import SchoofPsi17TotalAddStep12
import SchoofPsi17TotalAddStep13
import SchoofPsi17TotalAddStep14
import SchoofPsi17TotalAddStep15
import SchoofPsi17TotalAddStep16
import SchoofPsi17TotalAddStep17
import SchoofPsi17TotalAddStep18
import SchoofPsi17TotalAddStep19
import SchoofPsi17TotalAddStep20
import SchoofPsi17TotalAddStep21
import SchoofPsi17TotalAddStep22

/-! The checked primitive operations compose to the proposed point. -/
namespace Cryptopals.SchoofPsi17TotalAddFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17TotalAddData

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi17JacobianSource.second Cryptopals.SchoofPsi17ScalarData.ten =
    Cryptopals.SchoofPsi17JacobianSource.total := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi17TotalAddStep0.checked,
    Cryptopals.SchoofPsi17TotalAddStep1.checked,
    Cryptopals.SchoofPsi17TotalAddStep2.checked,
    Cryptopals.SchoofPsi17TotalAddStep3.checked,
    Cryptopals.SchoofPsi17TotalAddStep4.checked,
    Cryptopals.SchoofPsi17TotalAddStep5.checked,
    Cryptopals.SchoofPsi17TotalAddStep6.checked,
    Cryptopals.SchoofPsi17TotalAddStep7.checked,
    Cryptopals.SchoofPsi17TotalAddStep8.checked,
    Cryptopals.SchoofPsi17TotalAddStep9.checked,
    Cryptopals.SchoofPsi17TotalAddStep10.checked,
    Cryptopals.SchoofPsi17TotalAddStep11.checked,
    Cryptopals.SchoofPsi17TotalAddStep12.checked,
    Cryptopals.SchoofPsi17TotalAddStep13.checked,
    Cryptopals.SchoofPsi17TotalAddStep14.checked,
    Cryptopals.SchoofPsi17TotalAddStep15.checked,
    Cryptopals.SchoofPsi17TotalAddStep16.checked,
    Cryptopals.SchoofPsi17TotalAddStep17.checked,
    Cryptopals.SchoofPsi17TotalAddStep18.checked,
    Cryptopals.SchoofPsi17TotalAddStep19.checked,
    Cryptopals.SchoofPsi17TotalAddStep20.checked,
    Cryptopals.SchoofPsi17TotalAddStep21.checked,
    Cryptopals.SchoofPsi17TotalAddStep22.checked]
  rfl

end Cryptopals.SchoofPsi17TotalAddFinal
