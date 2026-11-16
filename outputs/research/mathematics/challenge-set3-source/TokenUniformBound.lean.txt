import Solution3_24
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Fintype.BigOperators

set_option autoImplicit false

/-! Exact finite-uniform negative-token counting, without assumptions about
MT output independence/uniformity. The 16-byte legacy/reference interface
is retained; the existing configurable 32-byte route has ample whole-event
margin for the 2000-second search window. No exhaustive enumeration runs. -/
namespace Cryptopals.TokenUniformBound

open FixedXor

abbrev Token (length : Nat) := Fin length → Fin 256

def sampleBytes {length : Nat} (sample : Token length) : List Byte :=
  List.ofFn (fun index => BitVec.ofFin (sample index))

theorem sample_bytes_length {length : Nat} (sample : Token length) :
    (sampleBytes sample).length = length := by simp only [sampleBytes, List.length_ofFn]

theorem sample_bytes_injective (length : Nat) : Function.Injective (@sampleBytes length) := by
  intro first second equal
  funext index
  have observed := congrArg (fun bytes : List Byte => bytes[index.val]?) equal
  simp only [sampleBytes, List.getElem?_ofFn, index.isLt, ↓reduceDIte, Option.some.injEq] at observed
  exact congrArg BitVec.toFin observed

def tokenVector (timestamp length : Nat) : Token length := fun index =>
  ((MTStream.token timestamp length)[index.val]'(by rw [MTStream.token_length]; exact index.isLt)).toFin

theorem token_vector_bytes (timestamp length : Nat) :
    sampleBytes (tokenVector timestamp length) = MTStream.token timestamp length := by
  apply List.ext_getElem
  · rw [sample_bytes_length, MTStream.token_length]
  · intro index leftBound rightBound
    simp only [sampleBytes, List.getElem_ofFn, tokenVector]

def acceptedTokens (length now window : Nat) : Finset (Token length) :=
  (TimestampSeed.candidates now window).toFinset.image (fun timestamp => tokenVector timestamp length)

theorem detector_accepts_iff (length now window : Nat) (sample : Token length) :
    MTStream.tokenSeeds (sampleBytes sample) now window ≠ [] ↔ sample ∈ acceptedTokens length now window := by
  constructor
  · intro nonempty
    obtain ⟨timestamp, member⟩ := List.exists_mem_of_ne_nil _ nonempty
    have properties := (FiniteSearch.mem_matching (fun stamp => MTStream.token stamp (sampleBytes sample).length)
      (sampleBytes sample) (TimestampSeed.candidates now window) timestamp).1 member
    apply Finset.mem_image.mpr
    refine ⟨timestamp, List.mem_toFinset.mpr properties.1, ?_⟩
    apply sample_bytes_injective length
    rw [token_vector_bytes]
    simpa only [sample_bytes_length] using properties.2
  · intro accepted
    obtain ⟨timestamp, member, same⟩ := Finset.mem_image.mp accepted
    have agrees : MTStream.token timestamp (sampleBytes sample).length = sampleBytes sample := by
      rw [sample_bytes_length, ← token_vector_bytes timestamp length, same]
    have found := FiniteSearch.matching_complete (fun stamp => MTStream.token stamp (sampleBytes sample).length)
      (sampleBytes sample) (TimestampSeed.candidates now window) timestamp (List.mem_toFinset.mp member) agrees
    change timestamp ∈ MTStream.tokenSeeds (sampleBytes sample) now window at found
    intro empty
    rw [show MTStream.tokenSeeds (sampleBytes sample) now window = [] from empty] at found
    cases found

theorem uniform_sample_space (length : Nat) : Fintype.card (Token length) = 256 ^ length := by
  simp only [Token, Fintype.card_pi_const, Fintype.card_fin]

theorem false_positive_count_bound (length now window : Nat) :
    (acceptedTokens length now window).card ≤ min window now + 1 := by
  calc
    (acceptedTokens length now window).card ≤ (TimestampSeed.candidates now window).toFinset.card :=
      Finset.card_image_le
    _ ≤ (TimestampSeed.candidates now window).length := List.toFinset_card_le _
    _ = min window now + 1 := by simp only [TimestampSeed.candidates, List.length_map, List.length_range]

theorem finite_uniform_failure_bound (length now window : Nat)
    (budget : (window + 1) * 2^128 ≤ 256^length) :
    (acceptedTokens length now window).card * 2^128 ≤ Fintype.card (Token length) := by
  rw [uniform_sample_space]
  have count := Nat.le_trans (false_positive_count_bound length now window)
    (Nat.add_le_add_right (Nat.min_le_left _ _) 1)
  exact Nat.le_trans (Nat.mul_le_mul_right (2^128) count) budget

theorem engineering_32_bytes (now window : Nat) (bounded : window ≤ 2000) :
    (acceptedTokens 32 now window).card * 2^128 ≤ Fintype.card (Token 32) := by
  apply finite_uniform_failure_bound
  have slots : window + 1 ≤ 2001 := by omega
  exact Nat.le_trans (Nat.mul_le_mul_right (2^128) slots) (by decide +kernel)

theorem engineering_18_bytes (now window : Nat) (bounded : window ≤ 2000) :
    (acceptedTokens 18 now window).card * 2^128 ≤ Fintype.card (Token 18) := by
  apply finite_uniform_failure_bound
  have slots : window + 1 ≤ 2001 := by omega
  exact Nat.le_trans (Nat.mul_le_mul_right (2^128) slots) (by decide +kernel)

theorem legacy_17_union_bound_insufficient : ¬(2001 * 2^128 ≤ 256^17) := by decide +kernel

theorem legacy_16_union_bound_insufficient : ¬(2001 * 2^128 ≤ 256^16) := by decide +kernel

theorem mixed_source_engineering_bound (now window negativeWeight totalWeight : Nat)
    (bounded : window ≤ 2000) (weight : negativeWeight ≤ totalWeight) :
    (negativeWeight * (acceptedTokens 32 now window).card) * 2^128 ≤
      totalWeight * Fintype.card (Token 32) := by
  calc
    (negativeWeight * (acceptedTokens 32 now window).card) * 2^128 =
        negativeWeight * ((acceptedTokens 32 now window).card * 2^128) := Nat.mul_assoc _ _ _
    _ ≤ negativeWeight * Fintype.card (Token 32) :=
      Nat.mul_le_mul_left negativeWeight (engineering_32_bytes now window bounded)
    _ ≤ totalWeight * Fintype.card (Token 32) := Nat.mul_le_mul_right _ weight

end Cryptopals.TokenUniformBound
