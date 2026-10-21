import SchoofPsi19CircuitP16Step0
import SchoofPsi19CircuitP16Step1
import SchoofPsi19CircuitP16Step2
import SchoofPsi19CircuitP16Step3
import SchoofPsi19CircuitP16Step4
import SchoofPsi19CircuitP16Step5
import SchoofPsi19CircuitP16Step6
import SchoofPsi19CircuitP16Step7
import SchoofPsi19CircuitP16Step8
import SchoofPsi19CircuitP16Step9
import SchoofPsi19CircuitP16Step10
import SchoofPsi19CircuitP16Step11
import SchoofPsi19CircuitP16Step12
import SchoofPsi19CircuitP16Step13
import SchoofPsi19CircuitP16Step14
import SchoofPsi19CircuitP16Step15
import SchoofPsi19CircuitP16Step16
import SchoofPsi19CircuitP16Step17
import SchoofPsi19CircuitP16Step18

namespace Cryptopals.SchoofPsi19CircuitP16Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi19ScalarData.p8 =
    Cryptopals.SchoofPsi19ScalarData.p16 := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitP16Step0.checked,
    Cryptopals.SchoofPsi19CircuitP16Step1.checked,
    Cryptopals.SchoofPsi19CircuitP16Step2.checked,
    Cryptopals.SchoofPsi19CircuitP16Step3.checked,
    Cryptopals.SchoofPsi19CircuitP16Step4.checked,
    Cryptopals.SchoofPsi19CircuitP16Step5.checked,
    Cryptopals.SchoofPsi19CircuitP16Step6.checked,
    Cryptopals.SchoofPsi19CircuitP16Step7.checked,
    Cryptopals.SchoofPsi19CircuitP16Step8.checked,
    Cryptopals.SchoofPsi19CircuitP16Step9.checked,
    Cryptopals.SchoofPsi19CircuitP16Step10.checked,
    Cryptopals.SchoofPsi19CircuitP16Step11.checked,
    Cryptopals.SchoofPsi19CircuitP16Step12.checked,
    Cryptopals.SchoofPsi19CircuitP16Step13.checked,
    Cryptopals.SchoofPsi19CircuitP16Step14.checked,
    Cryptopals.SchoofPsi19CircuitP16Step15.checked,
    Cryptopals.SchoofPsi19CircuitP16Step16.checked,
    Cryptopals.SchoofPsi19CircuitP16Step17.checked,
    Cryptopals.SchoofPsi19CircuitP16Step18.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitP16Final
