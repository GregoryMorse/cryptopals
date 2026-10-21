import SchoofPsi17EightXData

namespace Cryptopals.SchoofPsi17EightXStep14
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2 psi4Square)
open Cryptopals.SchoofPsi13ClassicalData (psi8)
open Cryptopals.SchoofPsi17ClassicalData (psi9)
open Cryptopals.SchoofPsi7PublishedData (coefficients)
open Cryptopals.SchoofPsi17EightXData
private abbrev field : Nat := 233970423115425145524320034830162017933
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi9 Cryptopals.SchoofPsi7PublishedData.coefficients = psi9Psi7 := by
  decide +kernel

end Cryptopals.SchoofPsi17EightXStep14
