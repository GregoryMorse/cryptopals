import SchoofPsi13RawSevenQData

namespace Cryptopals.SchoofPsi13RawSevenQStep1
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi3 psi4)
open Cryptopals.SchoofPsi13FastPair (cubic)
open Cryptopals.SchoofPsi13RawSevenFractionData (q)
open Cryptopals.SchoofPsi13RawSevenQData
private abbrev field : Nat := 233970423115425145524320034830162017933
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field psi3 psi4 = psi3Psi4 := by
  decide +kernel

end Cryptopals.SchoofPsi13RawSevenQStep1
