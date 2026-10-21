import ConcreteFault66CanonicalLiftStage28
import ConcreteFault66ClassifierStage28
import ConcreteFault66FullRunStage28
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage28. -/
namespace Cryptopals.ConcreteFault66AcceptedStage28
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 28))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 28) = some (officialActual 28) := by
  have hx : officialWitness 28 = 6996 := by decide
  have hk : officialKnown 28 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage28.bits := by decide
  have ha : officialActual 28 = true := by decide
  have hp : canonicalPointFromX (officialWitness 28) =
      some stage28_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage28.lift
  have ht : classify fault stage28_point (officialKnown 28) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage28.stage28_classified
  have hc : oracle fault stage28_point stage28_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage28.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 28))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 28) stage28_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage28
