import ConcreteFault66CanonicalLiftStage11
import ConcreteFault66ClassifierStage11
import ConcreteFault66FullRunStage11
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage11. -/
namespace Cryptopals.ConcreteFault66AcceptedStage11
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 11))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 11) = some (officialActual 11) := by
  have hx : officialWitness 11 = 1641 := by decide
  have hk : officialKnown 11 = [true, false, true, false, false, true, true, true, false, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage11.bits := by decide
  have ha : officialActual 11 = false := by decide
  have hp : canonicalPointFromX (officialWitness 11) =
      some stage11_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage11.lift
  have ht : classify fault stage11_point (officialKnown 11) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage11.stage11_classified
  have hc : oracle fault stage11_point stage11_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage11.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 11))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 11) stage11_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage11
