import ConcreteFault66AcceptedStage00
import ConcreteFault66AcceptedStage01
import ConcreteFault66AcceptedStage02
import ConcreteFault66AcceptedStage03
import ConcreteFault66AcceptedStage04
import ConcreteFault66AcceptedStage05
import ConcreteFault66AcceptedStage06
import ConcreteFault66AcceptedStage07
import ConcreteFault66AcceptedStage08
import ConcreteFault66AcceptedStage09
import ConcreteFault66AcceptedStage10
import ConcreteFault66AcceptedStage11
import ConcreteFault66AcceptedStage12
import ConcreteFault66AcceptedStage13
import ConcreteFault66AcceptedStage14
import ConcreteFault66AcceptedStage15
import ConcreteFault66AcceptedStage16
import ConcreteFault66AcceptedStage17
import ConcreteFault66AcceptedStage18
import ConcreteFault66AcceptedStage19
import ConcreteFault66AcceptedStage20
import ConcreteFault66AcceptedStage21
import ConcreteFault66AcceptedStage22
import ConcreteFault66AcceptedStage23
import ConcreteFault66AcceptedStage24
import ConcreteFault66AcceptedStage25
import ConcreteFault66AcceptedStage26
import ConcreteFault66AcceptedStage27
import ConcreteFault66AcceptedStage28
import ConcreteFault66AcceptedStage29
import ConcreteFault66RecoveryGoal

/-! Every imported theorem proves the real point lift, branch
classifier, and complete no-fault oracle at one official witness. -/
namespace Cryptopals.ConcreteFault66AcceptedBridge
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66Public
open Cryptopals.ConcreteCurve

theorem accepted_through (stage : Nat) (inside : stage ≤ 29) :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown stage))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness stage) = some (officialActual stage) := by
  interval_cases stage
  · exact Cryptopals.ConcreteFault66AcceptedStage00.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage01.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage02.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage03.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage04.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage05.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage06.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage07.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage08.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage09.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage10.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage11.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage12.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage13.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage14.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage15.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage16.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage17.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage18.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage19.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage20.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage21.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage22.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage23.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage24.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage25.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage26.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage27.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage28.accepted
  · exact Cryptopals.ConcreteFault66AcceptedStage29.accepted

/-- The official deterministic fixture's entire finite scan,
    final public-bit test, and exact scalar are proved together. -/
theorem official_recovery :
    ∃ cursor,
      indexedRecover canonicalPointFromX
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
  exact Cryptopals.ConcreteFault66RecoveryGoal.official_recovery_of_accepted_receipts
    canonicalPointFromX
      (fun stage inside => accepted_through stage (by omega))

/-- The certified official run consumes a single bounded coordinate interval
    for all thirty inferred bits; no stage silently restarts the search. -/
theorem official_recovery_finite_budget :
    ∃ cursor,
      indexedRecover canonicalPointFromX
        (fun stage candidate => classify fault candidate (officialKnown stage))
        (fun candidate => oracle fault candidate candidate officialOracleBits)
        (2 ^ 20) 30 0 2 =
          some (officialTargets.map (fun targeted => !targeted), cursor) ∧
      2 ≤ cursor ∧ cursor ≤ 2 ^ 20 + 1 ∧
      (officialTargets.map (fun targeted => !targeted)).length = 30 := by
  obtain ⟨cursor, recovered, _, _, _⟩ := official_recovery
  have bounds := indexed_recover_cursor_bounds canonicalPointFromX
    (fun stage candidate => classify fault candidate (officialKnown stage))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (2 ^ 20) 30 0 2
    (officialTargets.map (fun targeted => !targeted)) cursor
    (by omega) recovered
  exact ⟨cursor, recovered, bounds⟩

end Cryptopals.ConcreteFault66AcceptedBridge
