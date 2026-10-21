import SchoofPsi13RawSevenXZStep0
import SchoofPsi13RawSevenXZStep1
import SchoofPsi13RawSevenXZStep2
import SchoofPsi13RawSevenXZStep3
import SchoofPsi13RawSevenXZStep4
import SchoofPsi13RawSevenXZStep5
import SchoofPsi13RawSevenXZStep6
import SchoofPsi13RawSevenXZStep7
import SchoofPsi13RawSevenXZStep8
import SchoofPsi13RawSevenXZStep9
import SchoofPsi13RawSevenXZStep10
import SchoofPsi13RawSevenXZStep11
import SchoofPsi13RawSevenXZStep12
import SchoofPsi13RawSevenXZStep13
import SchoofPsi13RawSevenXZStep14
import SchoofPsi13RawSevenXZStep15
import SchoofPsi13RawSevenXZStep16
import SchoofPsi13RawSevenXZStep17
import SchoofPsi13RawSevenXZStep18

namespace Cryptopals.SchoofPsi13RawSevenXZFinal
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (three four seven)
open Cryptopals.SchoofPsi13RawSevenXZData

theorem seventh_x : (sourceAddDistinct three four).x = seven.x := by
  simp only [sourceAddDistinct, Id.run]
  simp only [Cryptopals.SchoofPsi13RawSevenXZStep0.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep1.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep2.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep3.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep4.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep5.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep6.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep7.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep8.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep9.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep10.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep11.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep12.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep13.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep14.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep15.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep16.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep17.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep18.checked]
  rfl

theorem seventh_z : (sourceAddDistinct three four).z = seven.z := by
  simp only [sourceAddDistinct, Id.run]
  simp only [Cryptopals.SchoofPsi13RawSevenXZStep0.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep1.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep2.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep3.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep4.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep5.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep6.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep7.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep8.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep9.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep10.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep11.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep12.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep13.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep14.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep15.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep16.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep17.checked,
    Cryptopals.SchoofPsi13RawSevenXZStep18.checked]
  rfl

end Cryptopals.SchoofPsi13RawSevenXZFinal
