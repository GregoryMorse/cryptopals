import SchoofPsi19CircuitF8Step0
import SchoofPsi19CircuitF8Step1
import SchoofPsi19CircuitF8Step2
import SchoofPsi19CircuitF8Step3
import SchoofPsi19CircuitF8Step4
import SchoofPsi19CircuitF8Step5
import SchoofPsi19CircuitF8Step6
import SchoofPsi19CircuitF8Step7
import SchoofPsi19CircuitF8Step8
import SchoofPsi19CircuitF8Step9
import SchoofPsi19CircuitF8Step10
import SchoofPsi19CircuitF8Step11
import SchoofPsi19CircuitF8Step12
import SchoofPsi19CircuitF8Step13
import SchoofPsi19CircuitF8Step14
import SchoofPsi19CircuitF8Step15
import SchoofPsi19CircuitF8Step16
import SchoofPsi19CircuitF8Step17
import SchoofPsi19CircuitF8Step18

namespace Cryptopals.SchoofPsi19CircuitF8Final
set_option maxRecDepth 32768
set_option maxHeartbeats 0

open Cryptopals.SchoofPsi19JacobianSource

theorem checked : sourceDouble curveA Cryptopals.SchoofPsi19ScalarData.f4 =
    Cryptopals.SchoofPsi19ScalarData.f8 := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi19CircuitF8Step0.checked,
    Cryptopals.SchoofPsi19CircuitF8Step1.checked,
    Cryptopals.SchoofPsi19CircuitF8Step2.checked,
    Cryptopals.SchoofPsi19CircuitF8Step3.checked,
    Cryptopals.SchoofPsi19CircuitF8Step4.checked,
    Cryptopals.SchoofPsi19CircuitF8Step5.checked,
    Cryptopals.SchoofPsi19CircuitF8Step6.checked,
    Cryptopals.SchoofPsi19CircuitF8Step7.checked,
    Cryptopals.SchoofPsi19CircuitF8Step8.checked,
    Cryptopals.SchoofPsi19CircuitF8Step9.checked,
    Cryptopals.SchoofPsi19CircuitF8Step10.checked,
    Cryptopals.SchoofPsi19CircuitF8Step11.checked,
    Cryptopals.SchoofPsi19CircuitF8Step12.checked,
    Cryptopals.SchoofPsi19CircuitF8Step13.checked,
    Cryptopals.SchoofPsi19CircuitF8Step14.checked,
    Cryptopals.SchoofPsi19CircuitF8Step15.checked,
    Cryptopals.SchoofPsi19CircuitF8Step16.checked,
    Cryptopals.SchoofPsi19CircuitF8Step17.checked,
    Cryptopals.SchoofPsi19CircuitF8Step18.checked]
  rfl

end Cryptopals.SchoofPsi19CircuitF8Final
