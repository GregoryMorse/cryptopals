import SchoofPsi13AddStep0
import SchoofPsi13AddStep1
import SchoofPsi13AddStep2
import SchoofPsi13AddStep3
import SchoofPsi13AddStep4
import SchoofPsi13AddStep5
import SchoofPsi13AddStep6
import SchoofPsi13AddStep7
import SchoofPsi13AddStep8
import SchoofPsi13AddStep9
import SchoofPsi13AddStep10
import SchoofPsi13AddStep11
import SchoofPsi13AddStep12
import SchoofPsi13AddStep13
import SchoofPsi13AddStep14
import SchoofPsi13AddStep15
import SchoofPsi13AddStep16
import SchoofPsi13AddStep17
import SchoofPsi13AddStep18
import SchoofPsi13AddStep19
import SchoofPsi13AddStep20
import SchoofPsi13AddStep21
import SchoofPsi13AddStep22

/-! The checked source addition is the proposed trace-scan point. -/
namespace Cryptopals.SchoofPsi13AddFinal

open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13AddData

theorem source_add_checked :
    sourceAddDistinct first second = ⟨x3, y3, z3⟩ := by
  simp only [sourceAddDistinct, Id.run, first, second]
  rw [Cryptopals.SchoofPsi13AddStep0.checked,
    Cryptopals.SchoofPsi13AddStep1.checked,
    Cryptopals.SchoofPsi13AddStep2.checked,
    Cryptopals.SchoofPsi13AddStep3.checked,
    Cryptopals.SchoofPsi13AddStep4.checked,
    Cryptopals.SchoofPsi13AddStep5.checked,
    Cryptopals.SchoofPsi13AddStep6.checked,
    Cryptopals.SchoofPsi13AddStep7.checked,
    Cryptopals.SchoofPsi13AddStep8.checked,
    Cryptopals.SchoofPsi13AddStep9.checked,
    Cryptopals.SchoofPsi13AddStep10.checked,
    Cryptopals.SchoofPsi13AddStep11.checked,
    Cryptopals.SchoofPsi13AddStep12.checked,
    Cryptopals.SchoofPsi13AddStep13.checked,
    Cryptopals.SchoofPsi13AddStep14.checked,
    Cryptopals.SchoofPsi13AddStep15.checked,
    Cryptopals.SchoofPsi13AddStep16.checked,
    Cryptopals.SchoofPsi13AddStep17.checked,
    Cryptopals.SchoofPsi13AddStep18.checked,
    Cryptopals.SchoofPsi13AddStep19.checked,
    Cryptopals.SchoofPsi13AddStep20.checked,
    Cryptopals.SchoofPsi13AddStep21.checked,
    Cryptopals.SchoofPsi13AddStep22.checked]
  rfl

theorem matches_scan : sourceAddDistinct first second = total := by
  rw [source_add_checked]
  rfl

end Cryptopals.SchoofPsi13AddFinal
