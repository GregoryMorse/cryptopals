import ConcreteFault66CanonicalLiftStage29
import ConcreteFault66ClassifierStage29
import ConcreteFault66FullRunStage29
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage29. -/
namespace Cryptopals.ConcreteFault66AcceptedStage29
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 29))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 29) = some (officialActual 29) := by
  have hx : officialWitness 29 = 7134 := by decide
  have hk : officialKnown 29 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage29.bits := by decide
  have ha : officialActual 29 = false := by decide
  have hp : canonicalPointFromX (officialWitness 29) =
      some stage29_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage29.lift
  have ht : classify fault stage29_point (officialKnown 29) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage29.stage29_classified
  have hc : oracle fault stage29_point stage29_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage29.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 29))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 29) stage29_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage29
