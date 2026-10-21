import SchoofPsi13RawSevenFractionData

namespace Cryptopals.SchoofPsi13RawSevenFractionStep2
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2)
open Cryptopals.SchoofPsi13RawSevenFractionData
private abbrev field : Nat := 233970423115425145524320034830162017933
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : multiplyIntegerLoops field [0, 1] psi7Square = xPsi7Sq := by
  decide +kernel

end Cryptopals.SchoofPsi13RawSevenFractionStep2
