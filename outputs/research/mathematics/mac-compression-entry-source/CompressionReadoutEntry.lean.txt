import CompressionUniqueRecovery
import CompressionLengthModel
import CompressionFinalRecovery

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionReadoutEntry
open CompressionBeam CompressionUniqueRecovery

variable {σ : Type} [LinearOrder σ]

/-- Count every candidate passed to the manual minimum collector, including
losers and ties. A candidate's alignment profile is cached for that visit. -/
def countedRun (score : Word → σ) (cap : Nat) (alphabet : Word) :
    Nat → List Word → List Word × Nat
  | 0, beam => (beam, 0)
  | count + 1, beam =>
      let candidates := extend alphabet beam
      let selected := (CompressionMinima.collect score cap candidates).winners
      let rest := countedRun score cap alphabet count selected
      (rest.1, candidates.length + rest.2)

theorem counted_run_exact (score : Word → σ) (cap : Nat) (alphabet : Word)
    (positive : 0 < cap) (count : Nat) (beam : List Word) :
    (countedRun score cap alphabet count beam).1 = runFrom score cap alphabet count beam ∧
    (countedRun score cap alphabet count beam).2 = queryCost score cap alphabet 1 count beam := by
  induction count generalizing beam with
  | zero => simp [countedRun, runFrom, queryCost]
  | succ count ih =>
      have collector := CompressionMinima.collector_matches_reference score cap positive
        (extend alphabet beam)
      have selected : (CompressionMinima.collect score cap (extend alphabet beam)).winners =
          step score cap alphabet beam := collector
      simp only [countedRun, selected, runFrom, queryCost, Nat.mul_one]
      exact ⟨(ih _).1, congrArg ((extend alphabet beam).length + ·) (ih _).2⟩

theorem complete_manual_readout (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup) (nonempty : 0 < target.length)
    (included : ∀ letter ∈ target, letter ∈ alphabet)
    (signal : UniqueNext score alphabet target) :
    (countedRun score cap alphabet target.length [[]]).1 = [target] ∧
    recover score cap alphabet target.length = some target ∧
    (countedRun score cap alphabet target.length [[]]).2 ≤
      target.length * (cap * alphabet.length) := by
  have computed := counted_run_exact score cap alphabet positive target.length [[]]
  refine ⟨?_, unique_recovers score cap alphabet target positive nodup nonempty included signal, ?_⟩
  · rw [computed.1]
    simpa only [run, List.take_length] using
      every_singleton_prefix score cap alphabet target positive nodup included signal target.length (by omega)
  · rw [computed.2]
    simpa only [Nat.mul_one] using
      query_cost_bound score cap alphabet 1 target.length [[]] (by simp; omega)

/-- A local certificate checks both minimum score and first-occurrence tie
rank. It cannot keep a ninth equal minimum when the cap is eight. -/
theorem tie_rank_sound (score : Word → σ) (cap : Nat) (alphabet : Word) (beam : List Word)
    (next : Word) (certificate : StageCertificate σ)
    (checked : checkStage score cap alphabet beam next certificate = true) :
    next ∈ step score cap alphabet beam := checked_stage_sound score cap alphabet beam next certificate checked

theorem complete_tied_readout (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (certificates : List (StageCertificate σ))
    (checked : checkCertificate score cap alphabet target certificates = true) :
    (countedRun score cap alphabet target.length [[]]).1 = [target] ∧
      recover score cap alphabet target.length = some target ∧
      (countedRun score cap alphabet target.length [[]]).2 ≤
        target.length * (cap * alphabet.length) := by
  have recovered := certificate_recovers score cap alphabet target certificates checked
  have result := (recover_success_iff score cap alphabet target.length target).mp recovered
  have computed := counted_run_exact score cap alphabet positive target.length [[]]
  refine ⟨computed.1.trans result.2, recovered, ?_⟩
  rw [computed.2]
  simpa only [Nat.mul_one] using
    query_cost_bound score cap alphabet 1 target.length [[]] (by simp; omega)

theorem no_bad_readout (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup) (nonempty : 0 < target.length)
    (included : ∀ letter ∈ target, letter ∈ alphabet)
    (signal : UniqueNext score alphabet target) :
    ¬ (recover score cap alphabet target.length ≠ some target) := by
  exact not_not_intro (unique_recovers score cap alphabet target positive nodup nonempty included signal)

/-- The separation admission is on the actual handwritten compressor and
the observed stream/CBC lengths, rather than an unconstrained score table. -/
theorem length_channel_readout (cbc : Bool) (alignments : List Word) (request : Word → Word)
    (marker alphabet target : Word) (nodup : alphabet.Nodup) (nonempty : 0 < target.length)
    (included : ∀ letter ∈ target, letter ∈ alphabet)
    (signal : UniqueNext (CompressionLengthModel.manualCandidateScore cbc alignments request marker)
      alphabet target) :
    recover (CompressionLengthModel.manualCandidateScore cbc alignments request marker)
      8 alphabet target.length = some target ∧
    recover (CompressionLengthModel.referenceCandidateScore cbc alignments request marker)
      8 alphabet target.length = some target ∧
    queryCost (CompressionLengthModel.manualCandidateScore cbc alignments request marker)
      8 alphabet alignments.length target.length [[]] ≤
      target.length * (8 * alphabet.length * alignments.length) := by
  have manual := unique_recovers _ 8 alphabet target (by decide) nodup nonempty included signal
  refine ⟨manual, ?_, query_cost_bound _ 8 alphabet alignments.length target.length [[]] (by simp)⟩
  have same : CompressionLengthModel.referenceCandidateScore cbc alignments request marker =
      CompressionLengthModel.manualCandidateScore cbc alignments request marker := by
    funext candidate
    exact (CompressionLengthModel.candidate_score_routes_agree cbc alignments request marker candidate).symm
  rw [same]
  exact manual

/-- The retained 44-byte challenge instance discharges the signal premise
through the checked exact suffix/compressor proofs, for both channels. -/
theorem official_instance_complete (cbc : Bool) :
    recover (CompressionConcreteScores.actualScore cbc) 8 CompressionSuffixLayout.alphabet
      CompressionSuffixLayout.secret.length = some CompressionSuffixLayout.secret ∧
    queryCost (CompressionConcreteScores.actualScore cbc) 8 CompressionSuffixLayout.alphabet 65
      CompressionSuffixLayout.secret.length [[]] ≤ 1487200 := by
  constructor
  · exact CompressionFinalRecovery.both_length_channels_recover cbc
  · have bound := source_query_cap (CompressionConcreteScores.actualScore cbc)
      CompressionSuffixLayout.alphabet (by decide +kernel) CompressionSuffixLayout.secret.length
    exact bound.trans_eq (by decide +kernel)

end Cryptopals.CompressionReadoutEntry
