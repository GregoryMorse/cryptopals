import PaddingSampler128

set_option autoImplicit false

namespace Cryptopals.PaddingFiniteReadout47
open PaddingIntervals PaddingSampler128 PaddingUniformBudget UniformBelowLayout

def actualCandidate (message : Int) (population : Nat)
    (canonical : 0 ≤ message ∧ message < (population : Int)) : Fin population :=
  ⟨message.toNat, by omega⟩

/-- Exhaustive finite readout of candidates consistent with positive oracle
    observations. This is a mathematical fallback, with no efficiency claim. -/
noncomputable def compatibleCandidates (oracle : Int → Bool)
    (b : Int) (population space : Nat)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) :
    Finset (Fin population) := by
  classical
  exact Finset.univ.filter (fun rival => ∀ index value,
    streamOutputs population space (samplerAttempts (recoveryTrials population))
      (recoveryTrials population) words index = some value →
    oracle ((value : Int) + 1) = true →
    PrefixAccepted ((rival.val : Int) * ((value : Int) + 1)) (population : Int) b)

theorem good_stream_unique_readout (message b : Int) (population space : Nat)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b)
    (words : Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space)
    (good : words ∉ badStreams message b population space) :
    compatibleCandidates oracle b population space words =
      {actualCandidate message population canonicalMessage} := by
  classical
  let actual := actualCandidate message population canonicalMessage
  have actualValue : (actual.val : Int) = message := by
    dsimp [actual, actualCandidate]
    omega
  change compatibleCandidates oracle b population space words = {actual}
  apply Finset.Subset.antisymm
  · intro rival member
    have candidate : ∀ index value,
        streamOutputs population space (samplerAttempts (recoveryTrials population))
          (recoveryTrials population) words index = some value →
        oracle ((value : Int) + 1) = true →
        PrefixAccepted ((rival.val : Int) * ((value : Int) + 1)) (population : Int) b :=
      (Finset.mem_filter.mp member).2
    have equal := good_stream_identifies message (rival.val : Int) b population space
      ⟨by omega, by have bound := rival.isLt; omega⟩ words good
      (by
        intro index value found accepted
        exact candidate index value found ((honest _).2 accepted))
    apply Finset.mem_singleton.mpr
    apply Fin.ext
    omega
  · intro rival member
    have equal : rival = actual := Finset.mem_singleton.mp member
    subst rival
    apply Finset.mem_filter.mpr
    refine ⟨Finset.mem_univ _, ?_⟩
    intro index value found answer
    rw [actualValue]
    exact (honest _).1 answer

/-- The failure event for exhaustive readout of the finite source stream. -/
noncomputable def readoutFailure (message : Int) (oracle : Int → Bool)
    (b : Int) (population space : Nat)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int)) :
    Finset (Fin (recoveryTrials population * samplerAttempts (recoveryTrials population)) → Fin space) := by
  classical
  exact Finset.univ.filter (fun words =>
    compatibleCandidates oracle b population space words ≠
      {actualCandidate message population canonicalMessage})

theorem readout_failure_count_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    (readoutFailure message oracle b population space canonicalMessage).card * 2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have subset : readoutFailure message oracle b population space canonicalMessage ⊆
      badStreams message b population space := by
    intro words member
    by_contra good
    have unique := good_stream_unique_readout message b population space
      canonicalMessage oracle honest words good
    exact (Finset.mem_filter.mp member).2 unique
  calc
    (readoutFailure message oracle b population space canonicalMessage).card * 2 ^ 128 ≤
        (badStreams message b population space).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
      source_bad_count_128 message inverse b population space largeB even wide
        byteWidth canonicalMessage inverseLaw within half

theorem readout_failure_fraction_128 (message inverse b : Int) (population space : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (population : Int) b) :
    ((readoutFailure message oracle b population space canonicalMessage).card : ℚ) /
      (space : ℚ) ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := readout_failure_count_128 message inverse b population space
    largeB even wide byteWidth canonicalMessage inverseLaw within half oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingFiniteReadout47
