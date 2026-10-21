import SchoofPsi19CircuitP2Step0
import SchoofPsi19CircuitP2Step1
import SchoofPsi19CircuitP2Step2
import SchoofPsi19CircuitP2Step3
import SchoofPsi19CircuitP2Step4
import SchoofPsi19CircuitP2Step5
import SchoofPsi19CircuitP2Step6
import SchoofPsi19CircuitP2Step7
import SchoofPsi19CircuitP2Step8
import SchoofPsi19CircuitP2Step9
import SchoofPsi19CircuitP2Step10
import SchoofPsi19CircuitP2Step11
import SchoofPsi19CircuitP2Step12
import SchoofPsi19CircuitP2Step13
import SchoofPsi19CircuitP2Step14
import SchoofPsi19CircuitP2Step15
import SchoofPsi19CircuitP2Step16
import SchoofPsi19CircuitP2Step17
import SchoofPsi19CircuitP2Step18

namespace Cryptopals.SchoofPsi19CircuitP2Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi19JacobianSource.origin =
    Cryptopals.SchoofPsi19ScalarData.p2 := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitP2Step0.checked,
    Cryptopals.SchoofPsi19CircuitP2Step1.checked,
    Cryptopals.SchoofPsi19CircuitP2Step2.checked,
    Cryptopals.SchoofPsi19CircuitP2Step3.checked,
    Cryptopals.SchoofPsi19CircuitP2Step4.checked,
    Cryptopals.SchoofPsi19CircuitP2Step5.checked,
    Cryptopals.SchoofPsi19CircuitP2Step6.checked,
    Cryptopals.SchoofPsi19CircuitP2Step7.checked,
    Cryptopals.SchoofPsi19CircuitP2Step8.checked,
    Cryptopals.SchoofPsi19CircuitP2Step9.checked,
    Cryptopals.SchoofPsi19CircuitP2Step10.checked,
    Cryptopals.SchoofPsi19CircuitP2Step11.checked,
    Cryptopals.SchoofPsi19CircuitP2Step12.checked,
    Cryptopals.SchoofPsi19CircuitP2Step13.checked,
    Cryptopals.SchoofPsi19CircuitP2Step14.checked,
    Cryptopals.SchoofPsi19CircuitP2Step15.checked,
    Cryptopals.SchoofPsi19CircuitP2Step16.checked,
    Cryptopals.SchoofPsi19CircuitP2Step17.checked,
    Cryptopals.SchoofPsi19CircuitP2Step18.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitP2Final
