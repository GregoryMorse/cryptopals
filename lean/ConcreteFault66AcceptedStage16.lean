import ConcreteFault66CanonicalLiftStage16
import ConcreteFault66ClassifierStage16
import ConcreteFault66FullRunStage16
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage16. -/
namespace Cryptopals.ConcreteFault66AcceptedStage16
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 16))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 16) = some (officialActual 16) := by
  have hx : officialWitness 16 = 4185 := by decide
  have hk : officialKnown 16 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage16.bits := by decide
  have ha : officialActual 16 = false := by decide
  have hp : canonicalPointFromX (officialWitness 16) =
      some stage16_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage16.lift
  have ht : classify fault stage16_point (officialKnown 16) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage16.stage16_classified
  have hc : oracle fault stage16_point stage16_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage16.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 16))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 16) stage16_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage16
