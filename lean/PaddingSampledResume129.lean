import PaddingSampledIntervals47
import PaddingSource129

set_option autoImplicit false

namespace Cryptopals.PaddingSampledResume129
open PaddingIntervals PaddingSourceController PaddingCandidateDescent47
open PaddingSampledIntervals47 UniformBelowLayout
open Cryptopals.PaddingSecurityBudget47 Cryptopals.PaddingSource129

abbrev SourceWords129 (population space : Nat) :=
  Fin (recoveryTrialsFor 130 population *
    samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) → Fin space

def sourceObservations129 (population space : Nat)
    (words : SourceWords129 population space) : List (Option Nat) :=
  (List.finRange (recoveryTrialsFor 130 population)).map
    (streamOutputs population space
      (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
      (recoveryTrialsFor 130 population) words)

theorem source_observation_mem129 (population space : Nat)
    (words : SourceWords129 population space) (value : Nat) :
    some value ∈ sourceObservations129 population space words ↔
      ∃ index, streamOutputs population space
        (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
        (recoveryTrialsFor 130 population) words index = some value := by
  simp only [sourceObservations129, List.mem_map, List.mem_finRange, true_and]

theorem good_stream_resume_singleton129 (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords129 population space)
    (good : words ∉ badStreams129 message b population space) :
    candidates b (replay oracle (population : Int) b
      (sourceObservations129 population space words) intervals) = {message} := by
  classical
  apply Finset.Subset.antisymm
  · intro rival member
    obtain ⟨before, observed⟩ := (candidates_replay_iff oracle (population : Int) b
      rival (sourceObservations129 population space words) intervals positiveB threeB).mp member
    have range := Finset.mem_Ico.mp (Finset.mem_filter.mp before).1
    have canonicalRival : 0 ≤ rival ∧ rival < (population : Int) := by omega
    have equal := good_stream_identifies129 message rival b population space canonicalRival
      words good (by
        intro index value found trueAccepted
        exact observed value ((source_observation_mem129 population space words value).mpr
          ⟨index, found⟩) ((honest _).2 trueAccepted))
    exact Finset.mem_singleton.mpr equal.symm
  · intro rival member
    have equal : rival = message := Finset.mem_singleton.mp member
    subst rival
    apply (candidates_replay_iff oracle (population : Int) b message
      (sourceObservations129 population space words) intervals positiveB threeB).mpr
    refine ⟨retained, ?_⟩
    intro value _ accepted
    exact (honest _).1 accepted

theorem good_stream_resume_head129 (message b : Int) (population space : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (intervals : List Interval) (domain : IntervalDomain b intervals)
    (retained : message ∈ candidates b intervals)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : SourceWords129 population space)
    (good : words ∉ badStreams129 message b population space) :
    (replay oracle (population : Int) b
      (sourceObservations129 population space words) intervals).head? =
        some (message, message) :=
  head_of_singleton_candidates b message _
    (replay_domain oracle (population : Int) b _ intervals domain)
    (good_stream_resume_singleton129 message b population space positiveB threeB
      intervals retained oracle honest words good)

end Cryptopals.PaddingSampledResume129
