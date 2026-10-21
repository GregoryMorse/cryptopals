import ConcreteFault66CanonicalLiftStage20
import ConcreteFault66ClassifierStage20
import ConcreteFault66FullRunStage20
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage20. -/
namespace Cryptopals.ConcreteFault66AcceptedStage20
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 20))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 20) = some (officialActual 20) := by
  have hx : officialWitness 20 = 4879 := by decide
  have hk : officialKnown 20 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage20.bits := by decide
  have ha : officialActual 20 = true := by decide
  have hp : canonicalPointFromX (officialWitness 20) =
      some stage20_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage20.lift
  have ht : classify fault stage20_point (officialKnown 20) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage20.stage20_classified
  have hc : oracle fault stage20_point stage20_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage20.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 20))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 20) stage20_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage20
