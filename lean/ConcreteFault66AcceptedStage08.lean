import ConcreteFault66CanonicalLiftStage08
import ConcreteFault66ClassifierStage08
import ConcreteFault66FullRunStage08
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage08. -/
namespace Cryptopals.ConcreteFault66AcceptedStage08
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 8))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 8) = some (officialActual 8) := by
  have hx : officialWitness 8 = 1052 := by decide
  have hk : officialKnown 8 = [true, false, true, false, false, true, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage08.bits := by decide
  have ha : officialActual 8 = false := by decide
  have hp : canonicalPointFromX (officialWitness 8) =
      some stage08_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage08.lift
  have ht : classify fault stage08_point (officialKnown 8) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage08.stage08_classified
  have hc : oracle fault stage08_point stage08_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage08.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 8))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 8) stage08_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage08
