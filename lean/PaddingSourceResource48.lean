import PaddingSecurityBudget47
import UniformBelowLayout

set_option autoImplicit false

namespace Cryptopals.PaddingSourceResource48
open Cryptopals.PaddingSecurityBudget47
open Cryptopals.PaddingUniformBudget
open Cryptopals.UniformBelowLayout

/-- The 130-bit controller profile schedules at least this many fixed-block
    observations, independent of the RSA modulus. -/
theorem recovery_trials_lower (population : Nat) :
    34078720 ≤ recoveryTrialsFor 130 population := by
  change 34078720 ≤ (4 * 256 ^ 2) * (130 + population.size)
  norm_num
  omega

/-- Every scheduled observation reserves at least 130 sampler positions. -/
theorem sampler_attempts_lower (population : Nat) :
    130 ≤ samplerAttemptsFor 130 (recoveryTrialsFor 130 population) := by
  simp only [samplerAttemptsFor]
  omega

/-- A flat preallocated source for the proved fallback profile has at least
    4,430,233,600 coordinates. This counts reserved positions, not positions
    necessarily consumed by a lazy first-acceptance implementation. -/
theorem reserved_raw_words_lower (population : Nat) :
    4430233600 ≤ recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population) := by
  have trials := recovery_trials_lower population
  have attempts := sampler_attempts_lower population
  have product := Nat.mul_le_mul trials attempts
  norm_num at product
  exact product

/-- The flat source's minimum coordinate count already exceeds 32-bit
    unsigned indexing. A streaming policy or a wider index is required. -/
theorem reserved_words_exceed_u32 (population : Nat) :
    (2 : Nat) ^ 32 < recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population) := by
  have bound := reserved_raw_words_lower population
  norm_num
  omega

/-- One capped sampler request depends only on its own reserved block.
    Values in other blocks can be generated later without changing it. -/
theorem stream_output_block_congr
    (bound space attempts requests : Nat)
    (first second : Fin (requests * attempts) → Fin space)
    (request : Fin requests)
    (agree : ∀ attempt : Fin attempts,
      first (sourceIndex attempts requests request attempt) =
        second (sourceIndex attempts requests request attempt)) :
    streamOutputs bound space attempts requests first request =
      streamOutputs bound space attempts requests second request := by
  rw [stream_outputs_source, stream_outputs_source]
  have sameBlock :
      (fun attempt => first (sourceIndex attempts requests request attempt)) =
      (fun attempt => second (sourceIndex attempts requests request attempt)) :=
    funext agree
  rw [sameBlock]

/-- Agreeing on the first `cutoff` blocks makes every observation before
    `cutoff` identical, regardless of future source words. -/
theorem stream_outputs_prefix_congr
    (bound space attempts requests cutoff : Nat)
    (first second : Fin (requests * attempts) → Fin space)
    (agree : ∀ request : Fin requests, request.val < cutoff →
      ∀ attempt : Fin attempts,
        first (sourceIndex attempts requests request attempt) =
          second (sourceIndex attempts requests request attempt))
    (request : Fin requests) (before : request.val < cutoff) :
    streamOutputs bound space attempts requests first request =
      streamOutputs bound space attempts requests second request :=
  stream_output_block_congr bound space attempts requests first second request
    (agree request before)

/-- For at most 4096-bit modulus values, the reserved controller source fits
    in a 38-bit flat index. Thus a 64-bit index suffices even though 32 bits
    do not. This is an address bound, not a memory allocation requirement. -/
theorem reserved_words_below_2pow38 (population : Nat)
    (bits : population.size ≤ 4096) :
    recoveryTrialsFor 130 population *
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population) <
        (2 : Nat) ^ 38 := by
  have trialBound : recoveryTrialsFor 130 population ≤ 1107820544 := by
    change (4 * 256 ^ 2) * (130 + population.size) ≤ 1107820544
    norm_num
    omega
  have trialBits : (recoveryTrialsFor 130 population).size ≤ 31 := by
    rw [Nat.size_le]
    omega
  have attemptsBound :
      samplerAttemptsFor 130 (recoveryTrialsFor 130 population) ≤ 161 := by
    change 130 + (recoveryTrialsFor 130 population).size ≤ 161
    omega
  have product := Nat.mul_le_mul trialBound attemptsBound
  norm_num at product ⊢
  omega

end Cryptopals.PaddingSourceResource48
