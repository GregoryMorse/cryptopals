import SchoofPsi17NineRData

namespace Cryptopals.SchoofPsi17NineREightProduct

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi17ClassicalData (eightCube)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2Square)
open Cryptopals.SchoofPsi17EightYData (sourceY8)
open Cryptopals.SchoofPsi17NineRData
private abbrev field : Nat := 233970423115425145524320034830162017933
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field eightCube psi2Square = eightProduct := by
  decide +kernel

end Cryptopals.SchoofPsi17NineREightProduct
