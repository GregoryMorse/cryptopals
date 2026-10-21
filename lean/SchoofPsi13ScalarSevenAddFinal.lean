import SchoofPsi13ScalarSevenAddStep0
import SchoofPsi13ScalarSevenAddStep1
import SchoofPsi13ScalarSevenAddStep2
import SchoofPsi13ScalarSevenAddStep3
import SchoofPsi13ScalarSevenAddStep4
import SchoofPsi13ScalarSevenAddStep5
import SchoofPsi13ScalarSevenAddStep6
import SchoofPsi13ScalarSevenAddStep7
import SchoofPsi13ScalarSevenAddStep8
import SchoofPsi13ScalarSevenAddStep9
import SchoofPsi13ScalarSevenAddStep10
import SchoofPsi13ScalarSevenAddStep11
import SchoofPsi13ScalarSevenAddStep12
import SchoofPsi13ScalarSevenAddStep13
import SchoofPsi13ScalarSevenAddStep14
import SchoofPsi13ScalarSevenAddStep15
import SchoofPsi13ScalarSevenAddStep16
import SchoofPsi13ScalarSevenAddStep17
import SchoofPsi13ScalarSevenAddStep18
import SchoofPsi13ScalarSevenAddStep19
import SchoofPsi13ScalarSevenAddStep20
import SchoofPsi13ScalarSevenAddStep21
import SchoofPsi13ScalarSevenAddStep22

/-! Checked small-scalar Jacobian addition gives the proposed 7P. -/
namespace Cryptopals.SchoofPsi13ScalarSevenAddFinal
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13ScalarSevenAddData

theorem checked_intermediates :
    sourceAddDistinct three four = ⟨x3, y3, z3⟩ := by
  simp only [sourceAddDistinct, Id.run]
  simp only [Cryptopals.SchoofPsi13ScalarSevenAddStep0.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep1.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep2.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep3.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep4.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep5.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep6.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep7.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep8.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep9.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep10.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep11.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep12.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep13.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep14.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep15.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep16.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep17.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep18.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep19.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep20.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep21.checked,
    Cryptopals.SchoofPsi13ScalarSevenAddStep22.checked]
  rfl

theorem checked : sourceAddDistinct three four = seven := by
  rw [checked_intermediates]
  rfl

end Cryptopals.SchoofPsi13ScalarSevenAddFinal
