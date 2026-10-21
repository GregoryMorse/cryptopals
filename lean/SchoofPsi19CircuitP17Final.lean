import SchoofPsi19CircuitP17Step0
import SchoofPsi19CircuitP17Step1
import SchoofPsi19CircuitP17Step2
import SchoofPsi19CircuitP17Step3
import SchoofPsi19CircuitP17Step4
import SchoofPsi19CircuitP17Step5
import SchoofPsi19CircuitP17Step6
import SchoofPsi19CircuitP17Step7
import SchoofPsi19CircuitP17Step8
import SchoofPsi19CircuitP17Step9
import SchoofPsi19CircuitP17Step10
import SchoofPsi19CircuitP17Step11
import SchoofPsi19CircuitP17Step12
import SchoofPsi19CircuitP17Step13
import SchoofPsi19CircuitP17Step14
import SchoofPsi19CircuitP17Step15
import SchoofPsi19CircuitP17Step16
import SchoofPsi19CircuitP17Step17
import SchoofPsi19CircuitP17Step18
import SchoofPsi19CircuitP17Step19
import SchoofPsi19CircuitP17Step20
import SchoofPsi19CircuitP17Step21
import SchoofPsi19CircuitP17Step22

namespace Cryptopals.SchoofPsi19CircuitP17Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceAddDistinct Cryptopals.SchoofPsi19JacobianSource.origin Cryptopals.SchoofPsi19ScalarData.p16 =
    Cryptopals.SchoofPsi19ScalarData.p17 := by
  simp only [sourceAddDistinct, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitP17Step0.checked,
    Cryptopals.SchoofPsi19CircuitP17Step1.checked,
    Cryptopals.SchoofPsi19CircuitP17Step2.checked,
    Cryptopals.SchoofPsi19CircuitP17Step3.checked,
    Cryptopals.SchoofPsi19CircuitP17Step4.checked,
    Cryptopals.SchoofPsi19CircuitP17Step5.checked,
    Cryptopals.SchoofPsi19CircuitP17Step6.checked,
    Cryptopals.SchoofPsi19CircuitP17Step7.checked,
    Cryptopals.SchoofPsi19CircuitP17Step8.checked,
    Cryptopals.SchoofPsi19CircuitP17Step9.checked,
    Cryptopals.SchoofPsi19CircuitP17Step10.checked,
    Cryptopals.SchoofPsi19CircuitP17Step11.checked,
    Cryptopals.SchoofPsi19CircuitP17Step12.checked,
    Cryptopals.SchoofPsi19CircuitP17Step13.checked,
    Cryptopals.SchoofPsi19CircuitP17Step14.checked,
    Cryptopals.SchoofPsi19CircuitP17Step15.checked,
    Cryptopals.SchoofPsi19CircuitP17Step16.checked,
    Cryptopals.SchoofPsi19CircuitP17Step17.checked,
    Cryptopals.SchoofPsi19CircuitP17Step18.checked,
    Cryptopals.SchoofPsi19CircuitP17Step19.checked,
    Cryptopals.SchoofPsi19CircuitP17Step20.checked,
    Cryptopals.SchoofPsi19CircuitP17Step21.checked,
    Cryptopals.SchoofPsi19CircuitP17Step22.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitP17Final
