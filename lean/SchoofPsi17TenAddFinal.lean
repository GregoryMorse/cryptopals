import SchoofPsi17TenAddStep0
import SchoofPsi17TenAddStep1
import SchoofPsi17TenAddStep2
import SchoofPsi17TenAddStep3
import SchoofPsi17TenAddStep4
import SchoofPsi17TenAddStep5
import SchoofPsi17TenAddStep6
import SchoofPsi17TenAddStep7
import SchoofPsi17TenAddStep8
import SchoofPsi17TenAddStep9
import SchoofPsi17TenAddStep10
import SchoofPsi17TenAddStep11
import SchoofPsi17TenAddStep12
import SchoofPsi17TenAddStep13
import SchoofPsi17TenAddStep14
import SchoofPsi17TenAddStep15
import SchoofPsi17TenAddStep16
import SchoofPsi17TenAddStep17
import SchoofPsi17TenAddStep18
import SchoofPsi17TenAddStep19
import SchoofPsi17TenAddStep20
import SchoofPsi17TenAddStep21
import SchoofPsi17TenAddStep22

/-! The checked primitive operations compose to the proposed point. -/
namespace Cryptopals.SchoofPsi17TenAddFinal

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17TenAddData

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi17ScalarData.two Cryptopals.SchoofPsi17ScalarData.eight =
    Cryptopals.SchoofPsi17ScalarData.ten := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi17TenAddStep0.checked,
    Cryptopals.SchoofPsi17TenAddStep1.checked,
    Cryptopals.SchoofPsi17TenAddStep2.checked,
    Cryptopals.SchoofPsi17TenAddStep3.checked,
    Cryptopals.SchoofPsi17TenAddStep4.checked,
    Cryptopals.SchoofPsi17TenAddStep5.checked,
    Cryptopals.SchoofPsi17TenAddStep6.checked,
    Cryptopals.SchoofPsi17TenAddStep7.checked,
    Cryptopals.SchoofPsi17TenAddStep8.checked,
    Cryptopals.SchoofPsi17TenAddStep9.checked,
    Cryptopals.SchoofPsi17TenAddStep10.checked,
    Cryptopals.SchoofPsi17TenAddStep11.checked,
    Cryptopals.SchoofPsi17TenAddStep12.checked,
    Cryptopals.SchoofPsi17TenAddStep13.checked,
    Cryptopals.SchoofPsi17TenAddStep14.checked,
    Cryptopals.SchoofPsi17TenAddStep15.checked,
    Cryptopals.SchoofPsi17TenAddStep16.checked,
    Cryptopals.SchoofPsi17TenAddStep17.checked,
    Cryptopals.SchoofPsi17TenAddStep18.checked,
    Cryptopals.SchoofPsi17TenAddStep19.checked,
    Cryptopals.SchoofPsi17TenAddStep20.checked,
    Cryptopals.SchoofPsi17TenAddStep21.checked,
    Cryptopals.SchoofPsi17TenAddStep22.checked]
  rfl

end Cryptopals.SchoofPsi17TenAddFinal
