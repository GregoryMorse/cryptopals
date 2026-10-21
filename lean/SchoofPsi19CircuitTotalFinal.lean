import SchoofPsi19CircuitTotalStep0
import SchoofPsi19CircuitTotalStep1
import SchoofPsi19CircuitTotalStep2
import SchoofPsi19CircuitTotalStep3
import SchoofPsi19CircuitTotalStep4
import SchoofPsi19CircuitTotalStep5
import SchoofPsi19CircuitTotalStep6
import SchoofPsi19CircuitTotalStep7
import SchoofPsi19CircuitTotalStep8
import SchoofPsi19CircuitTotalStep9
import SchoofPsi19CircuitTotalStep10
import SchoofPsi19CircuitTotalStep11
import SchoofPsi19CircuitTotalStep12
import SchoofPsi19CircuitTotalStep13
import SchoofPsi19CircuitTotalStep14
import SchoofPsi19CircuitTotalStep15
import SchoofPsi19CircuitTotalStep16
import SchoofPsi19CircuitTotalStep17
import SchoofPsi19CircuitTotalStep18
import SchoofPsi19CircuitTotalStep19
import SchoofPsi19CircuitTotalStep20
import SchoofPsi19CircuitTotalStep21
import SchoofPsi19CircuitTotalStep22

namespace Cryptopals.SchoofPsi19CircuitTotalFinal
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi19JacobianSource.second Cryptopals.SchoofPsi19ScalarData.p17 =
    Cryptopals.SchoofPsi19JacobianSource.total := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitTotalStep0.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep1.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep2.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep3.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep4.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep5.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep6.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep7.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep8.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep9.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep10.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep11.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep12.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep13.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep14.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep15.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep16.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep17.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep18.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep19.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep20.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep21.checked,
    Cryptopals.SchoofPsi19CircuitTotalStep22.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitTotalFinal
