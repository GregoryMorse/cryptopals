import SchoofPsi19CircuitP4Step0
import SchoofPsi19CircuitP4Step1
import SchoofPsi19CircuitP4Step2
import SchoofPsi19CircuitP4Step3
import SchoofPsi19CircuitP4Step4
import SchoofPsi19CircuitP4Step5
import SchoofPsi19CircuitP4Step6
import SchoofPsi19CircuitP4Step7
import SchoofPsi19CircuitP4Step8
import SchoofPsi19CircuitP4Step9
import SchoofPsi19CircuitP4Step10
import SchoofPsi19CircuitP4Step11
import SchoofPsi19CircuitP4Step12
import SchoofPsi19CircuitP4Step13
import SchoofPsi19CircuitP4Step14
import SchoofPsi19CircuitP4Step15
import SchoofPsi19CircuitP4Step16
import SchoofPsi19CircuitP4Step17
import SchoofPsi19CircuitP4Step18

namespace Cryptopals.SchoofPsi19CircuitP4Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi19ScalarData.p2 =
    Cryptopals.SchoofPsi19ScalarData.p4 := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitP4Step0.checked,
    Cryptopals.SchoofPsi19CircuitP4Step1.checked,
    Cryptopals.SchoofPsi19CircuitP4Step2.checked,
    Cryptopals.SchoofPsi19CircuitP4Step3.checked,
    Cryptopals.SchoofPsi19CircuitP4Step4.checked,
    Cryptopals.SchoofPsi19CircuitP4Step5.checked,
    Cryptopals.SchoofPsi19CircuitP4Step6.checked,
    Cryptopals.SchoofPsi19CircuitP4Step7.checked,
    Cryptopals.SchoofPsi19CircuitP4Step8.checked,
    Cryptopals.SchoofPsi19CircuitP4Step9.checked,
    Cryptopals.SchoofPsi19CircuitP4Step10.checked,
    Cryptopals.SchoofPsi19CircuitP4Step11.checked,
    Cryptopals.SchoofPsi19CircuitP4Step12.checked,
    Cryptopals.SchoofPsi19CircuitP4Step13.checked,
    Cryptopals.SchoofPsi19CircuitP4Step14.checked,
    Cryptopals.SchoofPsi19CircuitP4Step15.checked,
    Cryptopals.SchoofPsi19CircuitP4Step16.checked,
    Cryptopals.SchoofPsi19CircuitP4Step17.checked,
    Cryptopals.SchoofPsi19CircuitP4Step18.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitP4Final
