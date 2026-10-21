import Fault66OfficialSchedule
import ConcreteFault66Inference
import ConcreteFault66Public

/-! The fixed-fixture Challenge 66 recovery theorem. Its only remaining
premises are the thirty accepted-probe observations at the published x
coordinates under the actual deterministic fault predicate. -/
namespace Cryptopals.ConcreteFault66RecoveryGoal

open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66Public
open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point

theorem official_recovery_of_accepted_receipts
    (pointFromX : Nat → Option Point)
    (accepted : ∀ stage, stage < 30 →
      indexedProbe pointFromX
        (fun candidate => classify fault candidate (officialKnown stage))
        (fun candidate => oracle fault candidate candidate officialOracleBits)
        (officialWitness stage) = some (officialActual stage)) :
    ∃ cursor,
      indexedRecover pointFromX
        (fun stage candidate => classify fault candidate (officialKnown stage))
        (fun candidate => oracle fault candidate candidate officialOracleBits)
        (2 ^ 20) 30 0 2 =
          some (officialTargets.map (fun targeted => !targeted), cursor) ∧
      cursor ≤ officialWitness 30 + 1 ∧
      finalBitFromPublic challenge60BasePoint
        (coefficient 1 (officialTargets.map (fun targeted => !targeted)))
        officialPublic = some true ∧
      2 * coefficient 1 (officialTargets.map (fun targeted => !targeted)) + 1 =
        0xD3A5B79D := by
  obtain ⟨cursor, run, bound⟩ :=
    official_recover_from_receipts pointFromX fault accepted
  exact ⟨cursor, run, bound, official_final_bit, official_recovered_scalar⟩

end Cryptopals.ConcreteFault66RecoveryGoal
