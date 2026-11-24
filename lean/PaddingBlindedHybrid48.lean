import PaddingAdaptiveResumeJoin47

set_option autoImplicit false

namespace Cryptopals.PaddingBlindedHybrid48
open PaddingIntervals PaddingAdaptiveResumeJoin47 PaddingSampledResume47
open PaddingSampler128 PaddingUniformBudget

def blindedValue (message factor modulus : Int) : Int :=
  (message * factor) % modulus

def unblindResult (result : Option Int) (inverseFactor modulus : Int) : Option Int :=
  result.map (fun candidate => (candidate * inverseFactor) % modulus)

theorem unblind_roundtrip (message factor inverseFactor modulus : Int)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (factorInverseLaw : (factor * inverseFactor) % modulus = 1) :
    (blindedValue message factor modulus * inverseFactor) % modulus = message := by
  unfold blindedValue
  calc
    ((message * factor) % modulus * inverseFactor) % modulus =
        ((message * factor) * inverseFactor) % modulus := by
      simp only [Int.mul_emod, Int.emod_emod]
    _ = (message * (factor * inverseFactor)) % modulus := by rw [Int.mul_assoc]
    _ = (message * ((factor * inverseFactor) % modulus)) % modulus := by
      simp only [Int.mul_emod, Int.emod_emod]
    _ = message := by
      rw [factorInverseLaw, mul_one]
      exact Int.emod_eq_of_lt canonicalMessage.1 canonicalMessage.2

theorem blinded_unit (message factor inverseMessage inverseFactor modulus : Int)
    (messageInverseLaw : (message * inverseMessage) % modulus = 1)
    (factorInverseLaw : (factor * inverseFactor) % modulus = 1) :
    (blindedValue message factor modulus * (inverseFactor * inverseMessage)) % modulus = 1 := by
  unfold blindedValue
  calc
    ((message * factor) % modulus * (inverseFactor * inverseMessage)) % modulus =
        ((message * factor) * (inverseFactor * inverseMessage)) % modulus := by
      simp only [Int.mul_emod, Int.emod_emod]
    _ = ((message * inverseMessage) * (factor * inverseFactor)) % modulus := by
      rw [show (message * factor) * (inverseFactor * inverseMessage) =
        (message * inverseMessage) * (factor * inverseFactor) by ring]
    _ = (((message * inverseMessage) % modulus) *
          ((factor * inverseFactor) % modulus)) % modulus := by
      simp only [Int.mul_emod, Int.emod_emod]
    _ = 1 := by
      rw [messageInverseLaw, factorInverseLaw]
      have oneMod : (1 : Int) % modulus = 1 := by
        calc
          (1 : Int) % modulus = ((message * inverseMessage) % modulus) % modulus := by
            rw [messageInverseLaw]
          _ = 1 := by simpa only [Int.emod_emod] using messageInverseLaw
      simpa only [one_mul] using oneMod

theorem good_stream_unblinds (message factor inverseFactor b : Int)
    (population space fuel : Nat)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (factorInverseLaw : (factor * inverseFactor) % (population : Int) = 1)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (blindedPrefix : 2 * b ≤ blindedValue message factor (population : Int) ∧
      blindedValue message factor (population : Int) < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (blindedValue message factor (population : Int) * multiplier)
        (population : Int) b)
    (words : SourceWords population space)
    (good : words ∉ badStreams (blindedValue message factor (population : Int)) b
      population space) :
    unblindResult (hybridReadout oracle b population space fuel words)
      inverseFactor (population : Int) = some message := by
  have recovered := good_stream_hybrid_recovers
    (blindedValue message factor (population : Int)) b population space fuel
    positiveB threeB blindedPrefix oracle honest words good
  simp only [unblindResult, recovered, Option.map_some]
  exact congrArg some (unblind_roundtrip message factor inverseFactor
    (population : Int) canonicalMessage factorInverseLaw)

noncomputable def unblindedFailure (message inverseFactor b : Int)
    (oracle : Int → Bool) (population space fuel : Nat) :
    Finset (SourceWords population space) := by
  classical
  exact Finset.univ.filter (fun words =>
    unblindResult (hybridReadout oracle b population space fuel words)
      inverseFactor (population : Int) ≠ some message)

theorem unblinded_failure_count_128 (message factor inverseMessage inverseFactor b : Int)
    (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (messageInverseLaw : (message * inverseMessage) % (population : Int) = 1)
    (factorInverseLaw : (factor * inverseFactor) % (population : Int) = 1)
    (blindedPrefix : 2 * b ≤ blindedValue message factor (population : Int) ∧
      blindedValue message factor (population : Int) < 3 * b)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (blindedValue message factor (population : Int) * multiplier)
        (population : Int) b) :
    (unblindedFailure message inverseFactor b oracle population space fuel).card *
        2 ^ 128 ≤
      space ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) := by
  classical
  have sourceInverse := blinded_unit message factor inverseMessage inverseFactor
    (population : Int) messageInverseLaw factorInverseLaw
  have sourceCount := source_bad_count_128
    (blindedValue message factor (population : Int)) (inverseFactor * inverseMessage)
    b population space largeB even wide byteWidth
    (by omega) sourceInverse within half
  have subset : unblindedFailure message inverseFactor b oracle population space fuel ⊆
      badStreams (blindedValue message factor (population : Int)) b population space := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_stream_unblinds message factor inverseFactor b population space fuel
        canonicalMessage factorInverseLaw (by omega) (by omega) blindedPrefix
        oracle honest words good)
  exact Nat.le_trans
    (Nat.mul_le_mul_right (2 ^ 128) (Finset.card_le_card subset)) sourceCount

theorem unblinded_failure_fraction_128 (message factor inverseMessage inverseFactor b : Int)
    (population space fuel : Nat)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (messageInverseLaw : (message * inverseMessage) % (population : Int) = 1)
    (factorInverseLaw : (factor * inverseFactor) % (population : Int) = 1)
    (blindedPrefix : 2 * b ≤ blindedValue message factor (population : Int) ∧
      blindedValue message factor (population : Int) < 3 * b)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (blindedValue message factor (population : Int) * multiplier)
        (population : Int) b) :
    ((unblindedFailure message inverseFactor b oracle population space fuel).card : ℚ) /
      (space : ℚ) ^ (recoveryTrials population * samplerAttempts (recoveryTrials population)) ≤
        (1 : ℚ) / 2 ^ 128 := by
  have counted := unblinded_failure_count_128 message factor inverseMessage inverseFactor b
    population space fuel largeB even wide byteWidth canonicalMessage
    messageInverseLaw factorInverseLaw blindedPrefix within half oracle honest
  have positiveSpace : 0 < space := by omega
  have sourcePositive : (0 : ℚ) < (space : ℚ) ^
      (recoveryTrials population * samplerAttempts (recoveryTrials population)) :=
    pow_pos (Nat.cast_pos.mpr positiveSpace) _
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 128)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingBlindedHybrid48
