import SchoofPsi13RawSevenFractionStep5
import SchoofPsi13RawSevenFractionStep6

namespace Cryptopals.SchoofPsi13RawSevenFractionFinal
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi13ScalarData (seven)
open Cryptopals.SchoofPsi13RawSevenFractionData
private abbrev field : Nat := 233970423115425145524320034830162017933

theorem seventh_z_factor :
    multiplyIntegerLoops field psi7 q = seven.z.constant := by
  rw [Cryptopals.SchoofPsi13RawSevenFractionStep5.checked]
  rfl

theorem seventh_x_factor :
    multiplyIntegerLoops field phi7 qSq = seven.x.constant := by
  rw [Cryptopals.SchoofPsi13RawSevenFractionStep6.checked]
  rfl

end Cryptopals.SchoofPsi13RawSevenFractionFinal
