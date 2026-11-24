import PaddingSecurityBudget47
import UniformBelowLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

namespace Cryptopals.PaddingSource129
open Cryptopals.PaddingSecurityBudget47
open Cryptopals.PaddingUniformBudget
open Cryptopals.UniformBelowLayout
open UniformBelowCounting UniformBelowProduct UniformBelowTransfer UniformBelowLayout
open PaddingIntervals

noncomputable def badStreams129 (message b : Int) (population space : Nat) :
    Finset (Fin (recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) → Fin space) := by
  classical
  exact streamEvent space (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
    (recoveryTrialsFor 130 population)
    (anyFailure population space
      (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
      (recoveryTrialsFor 130 population) ∪
      selectedEvent population space
        (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
        (recoveryTrialsFor 130 population)
        (survivingRivalEventFor 130 message b population))

/-- Two 130-bit allocations combine into a whole 129-bit raw-source bound,
    including bounded-sampler exhaustion. -/
theorem source_bad_count_129 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population) :
    (badStreams129 message b population space).card * 2 ^ 129 ≤
      space ^ (recoveryTrialsFor 130 population *
        samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) := by
  have ideal := all_rivals_count_budget_bits 130 message inverse b population
    largeB even wide byteWidth canonicalMessage inverseLaw
  have rejection := sampler_count_budget_bits 130 population space
    (recoveryTrialsFor 130 population) within half
  exact whole_stream_budget population space
    (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
    (recoveryTrialsFor 130 population) 129 within (by omega)
    (survivingRivalEventFor 130 message b population) ideal rejection

theorem bad_streams_mem129 (message b : Int) (population space : Nat)
    (words : Fin (recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) → Fin space) :
    words ∈ badStreams129 message b population space ↔
      (∃ index, streamOutputs population space
        (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
        (recoveryTrialsFor 130 population) words index = none) ∨
      (∃ values ∈ survivingRivalEventFor 130 message b population, ∀ index,
        streamOutputs population space
          (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
          (recoveryTrialsFor 130 population) words index = some (values index).val) := by
  classical
  simp only [badStreams129, streamEvent, Finset.mem_filter, Finset.mem_univ,
    true_and, Finset.mem_union, any_failure_mem, selected_event_mem, streamOutputs]

theorem good_stream_separates129 (message b : Int) (population space : Nat)
    (words : Fin (recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) → Fin space)
    (good : words ∉ badStreams129 message b population space) :
    ∃ values : Fin (recoveryTrialsFor 130 population) → Fin population,
      (∀ index, streamOutputs population space
        (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
        (recoveryTrialsFor 130 population) words index = some (values index).val) ∧
      ∀ rival : Fin population, (rival.val : Int) ≠ message →
        ∃ index, values index ∈ goodQueries message (rival.val : Int) b population := by
  classical
  have noFailure : ∀ index, streamOutputs population space
      (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
      (recoveryTrialsFor 130 population) words index ≠ none := by
    intro index absent
    exact good ((bad_streams_mem129 message b population space words).mpr
      (Or.inl ⟨index, absent⟩))
  have success := (all_success_mem population space
    (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
    (recoveryTrialsFor 130 population)
    (blockEquiv space (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
      (recoveryTrialsFor 130 population) words)).mpr noFailure
  rw [all_success_partition] at success
  obtain ⟨values, _, found⟩ := (selected_event_mem population space
    (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
    (recoveryTrialsFor 130 population) Finset.univ _).mp success
  refine ⟨values, found, ?_⟩
  intro rival different
  by_contra absent
  have survives : values ∈ survivingRivalEventFor 130 message b population := by
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_univ _, rival, different, ?_⟩
    intro index member
    exact absent ⟨index, member⟩
  exact good ((bad_streams_mem129 message b population space words).mpr
    (Or.inr ⟨values, survives, found⟩))

theorem good_stream_identifies129 (message rival b : Int) (population space : Nat)
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int))
    (words : Fin (recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population)) → Fin space)
    (good : words ∉ badStreams129 message b population space)
    (compatible : ∀ index value,
      streamOutputs population space
        (samplerAttemptsFor 130 (recoveryTrialsFor 130 population))
        (recoveryTrialsFor 130 population) words index = some value →
      PrefixAccepted (message * ((value : Int) + 1)) (population : Int) b →
        PrefixAccepted (rival * ((value : Int) + 1)) (population : Int) b) :
    message = rival := by
  classical
  by_contra different
  obtain ⟨values, found, separates⟩ :=
    good_stream_separates129 message b population space words good
  let candidate : Fin population := ⟨rival.toNat, by omega⟩
  have candidateValue : (candidate.val : Int) = rival := by
    dsimp only [candidate]
    omega
  obtain ⟨index, member⟩ := separates candidate (by rw [candidateValue]; omega)
  have pair := (Finset.mem_filter.mp member).2
  rw [candidateValue] at pair
  exact pair.2 (compatible index (values index).val (found index) pair.1)

end Cryptopals.PaddingSource129
