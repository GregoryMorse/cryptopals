import UniformBelowLayout
import PaddingUniformBudget

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingSampler128
open UniformBelowCounting UniformBelowProduct UniformBelowTransfer UniformBelowLayout
open PaddingUniformBudget PaddingIntervals

/-- The entire source event: at least one bounded request exhausts, or the
    accepted query tuple fails to distinguish at least one canonical rival. -/
noncomputable def badStreams (message b : Int) (population space : Nat) :
    Finset (Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) :=
  streamEvent space (samplerAttempts (recoveryTrials population)) (recoveryTrials population)
    (anyFailure population space (samplerAttempts (recoveryTrials population)) (recoveryTrials population) ∪
      selectedEvent population space (samplerAttempts (recoveryTrials population)) (recoveryTrials population)
        (survivingRivalEvent message b population))

/-- This is a whole source-separation/sampler theorem, not a theorem about
    an efficient interval-controller readout. The latter remains required. -/
theorem source_bad_count_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population) :
    (badStreams message b population space).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  have ideal := all_rivals_count_budget message inverse b population largeB even wide byteWidth
    canonicalMessage inverseLaw
  have rejection := sampler_count_budget population space (recoveryTrials population) within half
  exact whole_stream_budget population space (samplerAttempts (recoveryTrials population))
    (recoveryTrials population) 128 within (by omega) (survivingRivalEvent message b population) ideal rejection

/-- Exact probability on the finite uniform raw-word source space. No
    empirical estimate or independent-accepted-draw hypothesis is used. -/
theorem source_bad_fraction_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population) :
    ((badStreams message b population space).card : ℚ) /
      (space : ℚ) ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := source_bad_count_128 message inverse b population space largeB even wide byteWidth
    canonicalMessage inverseLaw within half
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

theorem bad_streams_mem (message b : Int) (population space : Nat)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) :
    words ∈ badStreams message b population space ↔
      (∃ index, streamOutputs population space (samplerAttempts (recoveryTrials population))
        (recoveryTrials population) words index = none) ∨
      (∃ values ∈ survivingRivalEvent message b population, ∀ index,
        streamOutputs population space (samplerAttempts (recoveryTrials population))
          (recoveryTrials population) words index = some (values index).val) := by
  classical
  simp only [badStreams, streamEvent, Finset.mem_filter, Finset.mem_univ, true_and, Finset.mem_union,
    any_failure_mem, selected_event_mem, streamOutputs]

/-- Outside the whole source event, every requested value exists and every
    distinct canonical rival is contradicted by an actually returned query. -/
theorem good_stream_separates (message b : Int) (population space : Nat)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (good : words ∉ badStreams message b population space) :
    ∃ values : Fin (recoveryTrials population) → Fin population,
      (∀ index, streamOutputs population space (samplerAttempts (recoveryTrials population))
        (recoveryTrials population) words index = some (values index).val) ∧
      ∀ rival : Fin population, (rival.val : Int) ≠ message →
        ∃ index, values index ∈ goodQueries message (rival.val : Int) b population := by
  classical
  have noFailure : ∀ index, streamOutputs population space (samplerAttempts (recoveryTrials population))
      (recoveryTrials population) words index ≠ none := by
    intro index absent
    exact good ((bad_streams_mem message b population space words).mpr (Or.inl ⟨index, absent⟩))
  have success := (all_success_mem population space (samplerAttempts (recoveryTrials population))
    (recoveryTrials population) (blockEquiv space (samplerAttempts (recoveryTrials population))
      (recoveryTrials population) words)).mpr noFailure
  rw [all_success_partition] at success
  obtain ⟨values, _, found⟩ := (selected_event_mem population space
    (samplerAttempts (recoveryTrials population)) (recoveryTrials population) Finset.univ _).mp success
  refine ⟨values, found, ?_⟩
  intro rival different
  by_contra absent
  have survives : values ∈ survivingRivalEvent message b population := by
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_univ _, rival, different, ?_⟩
    intro index member
    exact absent ⟨index, member⟩
  exact good ((bad_streams_mem message b population space words).mpr
    (Or.inr ⟨values, survives, found⟩))

theorem good_stream_identifies (message rival b : Int) (population space : Nat)
    (canonicalRival : 0 ≤ rival ∧ rival < (population : Int))
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (good : words ∉ badStreams message b population space)
    (compatible : ∀ index value,
      streamOutputs population space (samplerAttempts (recoveryTrials population))
        (recoveryTrials population) words index = some value →
      PrefixAccepted (message * ((value : Int) + 1)) (population : Int) b →
        PrefixAccepted (rival * ((value : Int) + 1)) (population : Int) b) :
    message = rival := by
  classical
  by_contra different
  obtain ⟨values, found, separates⟩ := good_stream_separates message b population space words good
  let candidate : Fin population := ⟨rival.toNat, by omega⟩
  have candidateValue : (candidate.val : Int) = rival := by dsimp only [candidate]; omega
  obtain ⟨index, member⟩ := separates candidate (by rw [candidateValue]; omega)
  have pair := (Finset.mem_filter.mp member).2
  rw [candidateValue] at pair
  exact pair.2 (compatible index (values index).val (found index) pair.1)

theorem attempts_positive (requests : Nat) : 0 < samplerAttempts requests := by
  unfold samplerAttempts
  omega

theorem binary_space_bounds (population : Nat) (positive : 0 < population) :
    population ≤ 2 ^ population.size ∧ 2 ^ population.size ≤ 2 * population := by
  have sizePositive := Nat.size_pos.mpr positive
  have half := Nat.lt_size.mp (show population.size - 1 < population.size by omega)
  have sizeEq : population.size = (population.size - 1) + 1 := by omega
  refine ⟨Nat.le_of_lt (Nat.lt_size_self population), ?_⟩
  calc
    _ = 2 ^ (population.size - 1) * 2 := by rw [sizeEq, pow_succ]; simp only [Nat.add_sub_cancel]
    _ ≤ population * 2 := Nat.mul_le_mul_right 2 half
    _ = _ := Nat.mul_comm _ _

/-- Concrete variable-width binary source: its rejection-rate admissions are
    discharged from the public population, including a power-of-two bound. -/
theorem source_bad_binary_fraction_128 (message inverse b : Int) (population : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1) :
    ((badStreams message b population (2 ^ population.size)).card : ℚ) /
      ((2 ^ population.size : Nat) : ℚ) ^
        (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
          (1 : ℚ) / 2 ^ 128 := by
  have bounds := binary_space_bounds population (by omega)
  exact source_bad_fraction_128 message inverse b population (2 ^ population.size)
    largeB even wide byteWidth canonicalMessage inverseLaw bounds.1 bounds.2

set_option maxRecDepth 10000 in
theorem profile_attempt_and_word_caps :
    samplerAttempts (recoveryTrials (2 ^ 256 - 1)) = 156 ∧
    samplerAttempts (recoveryTrials (2 ^ 768 - 1)) = 157 ∧
    recoveryTrials (2 ^ 256 - 1) * samplerAttempts (recoveryTrials (2 ^ 256 - 1)) = 15744368640 ∧
    recoveryTrials (2 ^ 768 - 1) * samplerAttempts (recoveryTrials (2 ^ 768 - 1)) = 36917477376 := by
  decide

end Cryptopals.PaddingSampler128
