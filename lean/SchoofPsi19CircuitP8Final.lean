import SchoofPsi19CircuitP8Step0
import SchoofPsi19CircuitP8Step1
import SchoofPsi19CircuitP8Step2
import SchoofPsi19CircuitP8Step3
import SchoofPsi19CircuitP8Step4
import SchoofPsi19CircuitP8Step5
import SchoofPsi19CircuitP8Step6
import SchoofPsi19CircuitP8Step7
import SchoofPsi19CircuitP8Step8
import SchoofPsi19CircuitP8Step9
import SchoofPsi19CircuitP8Step10
import SchoofPsi19CircuitP8Step11
import SchoofPsi19CircuitP8Step12
import SchoofPsi19CircuitP8Step13
import SchoofPsi19CircuitP8Step14
import SchoofPsi19CircuitP8Step15
import SchoofPsi19CircuitP8Step16
import SchoofPsi19CircuitP8Step17
import SchoofPsi19CircuitP8Step18

namespace Cryptopals.SchoofPsi19CircuitP8Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi19ScalarData.p4 =
    Cryptopals.SchoofPsi19ScalarData.p8 := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitP8Step0.checked,
    Cryptopals.SchoofPsi19CircuitP8Step1.checked,
    Cryptopals.SchoofPsi19CircuitP8Step2.checked,
    Cryptopals.SchoofPsi19CircuitP8Step3.checked,
    Cryptopals.SchoofPsi19CircuitP8Step4.checked,
    Cryptopals.SchoofPsi19CircuitP8Step5.checked,
    Cryptopals.SchoofPsi19CircuitP8Step6.checked,
    Cryptopals.SchoofPsi19CircuitP8Step7.checked,
    Cryptopals.SchoofPsi19CircuitP8Step8.checked,
    Cryptopals.SchoofPsi19CircuitP8Step9.checked,
    Cryptopals.SchoofPsi19CircuitP8Step10.checked,
    Cryptopals.SchoofPsi19CircuitP8Step11.checked,
    Cryptopals.SchoofPsi19CircuitP8Step12.checked,
    Cryptopals.SchoofPsi19CircuitP8Step13.checked,
    Cryptopals.SchoofPsi19CircuitP8Step14.checked,
    Cryptopals.SchoofPsi19CircuitP8Step15.checked,
    Cryptopals.SchoofPsi19CircuitP8Step16.checked,
    Cryptopals.SchoofPsi19CircuitP8Step17.checked,
    Cryptopals.SchoofPsi19CircuitP8Step18.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitP8Final
