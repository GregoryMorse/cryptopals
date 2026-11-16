import PaddingOracleEntry
import CTRTableRecovery
import MTCloneObservation
import TokenUniformBound

set_option autoImplicit false

/-! Complete Set 3 bad events and the finite-uniform 32-byte token profile.
Language/crib and unique-seed admissions stay explicit. Complete matching
sets do not silently become guaranteed singleton readouts. -/
namespace Cryptopals.Set3ChallengeLedger

open FixedXor
abbrev Block := AES128.State

def Bad17 (oracle : PaddingOracleEntry.Oracle) (iv : Block) (plaintext : List Byte)
    (blocks : List Block) (key : Block) : Prop :=
  PaddingOracleEntry.recoverMessage oracle iv (CBC.encrypt key iv blocks) ≠ some plaintext

theorem no_bad_17 (oracle : PaddingOracleEntry.Oracle) (iv : Block) (plaintext : List Byte)
    (blocks : List Block) (key : Block) (honest : PaddingOracleEntry.OracleCorrect key oracle)
    (framed : blocks.flatMap Vector.toList = PKCS7.padded 16 plaintext) :
    ¬Bad17 oracle iv plaintext blocks key := by
  intro failed
  exact failed (PaddingOracleEntry.complete_framed_message key oracle iv plaintext blocks honest framed)

def Bad18 (key : Block) (nonce : BitVec 64) (offset : Nat) (data : List Byte) : Prop :=
  CTR.crypt key nonce offset (CTR.crypt key nonce offset data) ≠ data ∨
    (CTR.crypt key nonce offset data).length ≠ data.length ∨
    ∃ index, index < data.length ∧ ¬(offset + index) / 16 < 2^64

theorem no_bad_18 (key : Block) (nonce : BitVec 64) (offset : Nat) (data : List Byte)
    (range : offset + data.length ≤ CTR.capacity) : ¬Bad18 key nonce offset data := by
  rintro (wrong | length | ⟨index, selected, wraps⟩)
  · exact wrong (CTR.crypt_twice key nonce offset data)
  · exact length (CTR.crypt_length key nonce offset data)
  · exact wraps (CTR.every_selected_counter_does_not_wrap offset data.length index range selected)

def Bad19 (stream : Nat → Byte) (plaintext : List (List Byte)) (cribs : List CTRTableRecovery.Crib) : Prop :=
  CTRTableRecovery.recover (CTRStatistics.encryptRows stream plaintext) cribs ≠ some plaintext

theorem no_bad_19 (stream : Nat → Byte) (plaintext : List (List Byte)) (cribs : List CTRTableRecovery.Crib)
    (truth : ∀ crib ∈ cribs, CTRTableRecovery.CribTrue plaintext crib)
    (columns : ∀ constraints, CTRTableRecovery.deriveAll (CTRStatistics.encryptRows stream plaintext) cribs = some constraints →
      CTRTableRecovery.Separated (CTRStatistics.encryptRows stream plaintext) constraints stream) :
    ¬Bad19 stream plaintext cribs := by
  intro failed
  exact failed (CTRTableRecovery.complete_ragged_recovery stream plaintext cribs truth columns)

def Bad20 (stream : Nat → Byte) (plaintext : List (List Byte)) : Prop :=
  CTRTableRecovery.recoverCommon (CTRStatistics.encryptRows stream plaintext) ≠
    some (CTRTableRecovery.truncate plaintext)

theorem no_bad_20 (stream : Nat → Byte) (plaintext : List (List Byte))
    (columns : ∀ constraints, CTRTableRecovery.deriveAll
      (CTRStatistics.encryptRows stream (CTRTableRecovery.truncate plaintext)) [] = some constraints →
      CTRTableRecovery.Separated (CTRStatistics.encryptRows stream (CTRTableRecovery.truncate plaintext)) constraints stream) :
    ¬Bad20 stream plaintext := by
  intro failed
  exact failed (CTRTableRecovery.complete_common_recovery stream plaintext columns)

def Bad21 (seed : MersenneTwister.Word) (count : Nat) : Prop :=
  (MersenneTwister.seeded seed)[0] ≠ seed ∨
    (∃ index : Fin 623, (MersenneTwister.seeded seed)[index.val + 1] ≠
      1812433253 * ((MersenneTwister.seeded seed)[index.val] ^^^
        ((MersenneTwister.seeded seed)[index.val] >>> 30)) + BitVec.ofNat 32 (index.val + 1)) ∨
    (MersenneTwister.outputs (MersenneTwister.seeded seed) count).length ≠ count

theorem no_bad_21 (seed : MersenneTwister.Word) (count : Nat) : ¬Bad21 seed count := by
  rintro (first | ⟨index, recurrence⟩ | length)
  · exact first (MersenneTwister.seeded_first seed)
  · exact recurrence (MersenneTwister.seeded_recurrence seed index)
  · exact length (MersenneTwister.outputs_length _ count)

def Bad22 (output : MersenneTwister.Word) (now window : Nat) : Prop :=
  ¬∀ seed, seed ∈ TimestampSeed.recover output now window ↔
    (now - window ≤ seed ∧ seed ≤ now) ∧ TimestampSeed.firstOutput seed = output

theorem no_bad_22 (output : MersenneTwister.Word) (now window : Nat) : ¬Bad22 output now window := by
  intro failed
  exact failed (TimestampSeed.recovered_seed_iff output now window)

theorem unique_timestamp_readout (seed now window : Nat)
    (recent : now - window ≤ seed ∧ seed ≤ now)
    (unique : ∀ other, now - window ≤ other ∧ other ≤ now →
      TimestampSeed.firstOutput other = TimestampSeed.firstOutput seed → other = seed) :
    (TimestampSeed.recover (TimestampSeed.firstOutput seed) now window).head? = some seed := by
  apply FiniteSearch.unique_first_match
  · exact (TimestampSeed.candidate_bounds now window seed).2 recent
  · rfl
  · intro other member equal
    exact unique other ((TimestampSeed.candidate_bounds now window other).1 member) equal

theorem timestamp_candidate_count (now window : Nat) :
    (TimestampSeed.candidates now window).length = min window now + 1 := by
  simp only [TimestampSeed.candidates, List.length_map, List.length_range]

theorem timestamp_result_bound (output : MersenneTwister.Word) (now window : Nat) :
    (TimestampSeed.recover output now window).length ≤ window + 1 := by
  have bound := List.length_filter_le (fun seed => decide (TimestampSeed.firstOutput seed = output))
    (TimestampSeed.candidates now window)
  change (TimestampSeed.recover output now window).length ≤ (TimestampSeed.candidates now window).length at bound
  rw [timestamp_candidate_count] at bound
  exact Nat.le_trans bound (Nat.add_le_add_right (Nat.min_le_left _ _) 1)

def Bad23 (history : MersenneTwister.Window) (count : Nat) : Prop :=
  MersenneTwister.outputs (MTClone.clone (MTCloneObservation.observations history)) count ≠
    (MersenneTwister.outputs history (624 + count)).drop 624

theorem no_bad_23 (history : MersenneTwister.Window) (count : Nat) : ¬Bad23 history count := by
  intro failed
  exact failed (MTCloneObservation.clone_predicts_after_observation history count)

theorem token_candidates_iff (observed : List Byte) (now window timestamp : Nat) :
    timestamp ∈ MTStream.tokenSeeds observed now window ↔
      (now - window ≤ timestamp ∧ timestamp ≤ now) ∧ MTStream.token timestamp observed.length = observed := by
  rw [MTStream.tokenSeeds, FiniteSearch.mem_matching, TimestampSeed.candidate_bounds]

def Bad24Det (seed : MTStream.Seed) (prefixBytes suffix observed : List Byte) (now window : Nat) : Prop :=
  MTStream.crypt seed (MTStream.crypt seed (prefixBytes ++ suffix)) ≠ prefixBytes ++ suffix ∨
    seed ∉ MTStream.recover (MTStream.crypt seed (prefixBytes ++ suffix)) suffix ∨
    (¬∀ other, other ∈ MTStream.recover (MTStream.crypt seed (prefixBytes ++ suffix)) suffix ↔
      MTStream.suffixModel (MTStream.crypt seed (prefixBytes ++ suffix)) suffix other = suffix) ∨
    (¬∀ timestamp, timestamp ∈ MTStream.tokenSeeds observed now window ↔
      (now - window ≤ timestamp ∧ timestamp ≤ now) ∧ MTStream.token timestamp observed.length = observed)

theorem no_bad_24_det (seed : MTStream.Seed) (prefixBytes suffix observed : List Byte) (now window : Nat) :
    ¬Bad24Det seed prefixBytes suffix observed now window := by
  rintro (wrong | omitted | seeds | timestamps)
  · exact wrong (MTStream.crypt_twice seed (prefixBytes ++ suffix))
  · exact omitted (MTStream.known_suffix_search_complete seed prefixBytes suffix)
  · exact seeds (MTStream.recovered_seed_iff_suffix_matches _ suffix)
  · exact timestamps (token_candidates_iff observed now window)

theorem complete_16bit_candidate_bound (ciphertext suffix : List Byte) :
    (MTStream.recover ciphertext suffix).length ≤ 65536 := by
  have bound := List.length_filter_le (fun seed => decide (MTStream.suffixModel ciphertext suffix seed = suffix)) MTStream.seeds
  simpa only [MTStream.recover, FiniteSearch.matching, MTStream.seed_space_size] using bound

theorem recent_token_never_missed (timestamp now window length : Nat)
    (recent : now - window ≤ timestamp ∧ timestamp ≤ now) :
    MTStream.tokenSeeds (MTStream.token timestamp length) now window ≠ [] := by
  have member := MTStream.recent_token_detected timestamp now window length recent
  intro empty
  rw [empty] at member
  cases member

noncomputable def wholeNegative24 (seed : MTStream.Seed) (prefixBytes suffix : List Byte) (now window : Nat) :
    Finset (TokenUniformBound.Token 32) := by
  classical
  exact Finset.univ.filter fun sample =>
    Bad24Det seed prefixBytes suffix (TokenUniformBound.sampleBytes sample) now window ∨
      sample ∈ TokenUniformBound.acceptedTokens 32 now window

theorem whole_negative24_exact (seed : MTStream.Seed) (prefixBytes suffix : List Byte) (now window : Nat) :
    wholeNegative24 seed prefixBytes suffix now window = TokenUniformBound.acceptedTokens 32 now window := by
  classical
  apply Finset.ext
  intro sample
  simp only [wholeNegative24, Finset.mem_filter, Finset.mem_univ, true_and,
    no_bad_24_det seed prefixBytes suffix (TokenUniformBound.sampleBytes sample) now window, false_or]

theorem whole_24_engineering (seed : MTStream.Seed) (prefixBytes suffix : List Byte) (now window : Nat)
    (bounded : window ≤ 2000) :
    (wholeNegative24 seed prefixBytes suffix now window).card * 2^128 ≤
      Fintype.card (TokenUniformBound.Token 32) := by
  rw [whole_negative24_exact]
  exact TokenUniformBound.engineering_32_bytes now window bounded

theorem whole_24_mixture_engineering (seed : MTStream.Seed) (prefixBytes suffix : List Byte)
    (now window negativeWeight totalWeight : Nat) (bounded : window ≤ 2000)
    (weight : negativeWeight ≤ totalWeight) :
    (negativeWeight * (wholeNegative24 seed prefixBytes suffix now window).card) * 2^128 ≤
      totalWeight * Fintype.card (TokenUniformBound.Token 32) := by
  rw [whole_negative24_exact]
  exact TokenUniformBound.mixed_source_engineering_bound now window negativeWeight totalWeight bounded weight

end Cryptopals.Set3ChallengeLedger
