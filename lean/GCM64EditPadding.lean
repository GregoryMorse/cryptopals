import GCM64SmallCandidateRank

set_option autoImplicit false

/-! Embed the variable-size Moore interpolation words into the hosts'
fixed seventeen editable ciphertext blocks. -/
namespace Cryptopals.GCM64EditPadding

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension
open Cryptopals.GCM64SmallCandidateRank

variable {K : Type*} [CommRing K]

def padCoefficients {n : ℕ} (_bound : n ≤ 17)
    (coefficients : Fin n → K) (index : Fin 17) : K :=
  if inside : index.val < n then
    coefficients ⟨index.val, inside⟩
  else 0

theorem pad_shifted_sum {n : ℕ} (bound : n ≤ 17)
    (coefficients : Fin n → K) (x : K) :
    (∑ index : Fin 17,
      padCoefficients bound coefficients index *
        x ^ (2 ^ (index.val + 1))) =
      ∑ index : Fin n,
        coefficients index * x ^ (2 ^ (index.val + 1)) := by
  let term (index : ℕ) : K :=
    if inside : index < n then
      coefficients ⟨index, inside⟩ * x ^ (2 ^ (index + 1))
    else 0
  have left : (∑ index : Fin 17,
      padCoefficients bound coefficients index *
        x ^ (2 ^ (index.val + 1))) =
      ∑ index ∈ Finset.range 17, term index := by
    rw [Finset.sum_fin_eq_sum_range]
    apply Finset.sum_congr rfl
    intro index member
    have within : index < 17 := Finset.mem_range.mp member
    simp [term, padCoefficients, within]
  have right : (∑ index : Fin n,
      coefficients index * x ^ (2 ^ (index.val + 1))) =
      ∑ index ∈ Finset.range n, term index := by
    rw [Finset.sum_fin_eq_sum_range]
  rw [left, right]
  have tail : (∑ index ∈ Finset.Ico n 17, term index) = 0 := by
    apply Finset.sum_eq_zero
    intro index member
    have outside : ¬ index < n := by
      have lower := (Finset.mem_Ico.mp member).1
      omega
    simp [term, outside]
  have split := Finset.sum_range_add_sum_Ico term bound
  simpa only [tail, add_zero] using split.symm

noncomputable def sourceEdits {n : ℕ} (bound : n ≤ 17)
    (coefficients : Fin n → GCMField) : Fin 17 → GF128Bit.Word :=
  fun index => Classical.choose
    (wordToField_bijective.2 (padCoefficients bound coefficients index))

theorem sourceEdits_refines_field {n : ℕ} (bound : n ≤ 17)
    (coefficients : Fin n → GCMField) (index : Fin 17) :
    wordToField (sourceEdits bound coefficients index) =
      padCoefficients bound coefficients index :=
  Classical.choose_spec
    (wordToField_bijective.2 (padCoefficients bound coefficients index))

/-- The actual source-shaped 17-word squaring/multiplication map has the
same visible 32-bit effect as the interpolated `n`-word Moore sum. -/
theorem sourceEdits_match_smallEffect {n : ℕ} (bound : n ≤ 17)
    (coefficients : Fin n → GCMField)
    (candidates : Fin n → GF128Bit.Word) (candidate : Fin n) :
    firstThirtyTwoCoordinates
        (wordToField (sourceWordMap (sourceEdits bound coefficients)
          (candidates candidate))) =
      smallEffect coefficients (fun i => wordToField (candidates i))
        candidate := by
  unfold smallEffect
  rw [sourceWordMap_eq_moore_square]
  rw [← sourcePowers_eq_moore_square]
  simp_rw [sourceEdits_refines_field]
  rw [pad_shifted_sum]

/-- For 2–17 independent candidate words, the host's fixed 17 editable
word positions admit a 17-effect progress window with 16 forced tag bits.
This is a word-level theorem; the packed integer dependency rows in the
Python/C# loops still require a representation bridge. -/
theorem source_words_small_candidates_seventeen_effects {n : ℕ}
    (atLeastTwo : 2 ≤ n) (bound : n ≤ 17)
    (candidates : Fin n → GF128Bit.Word)
    (independent : Function.Injective
      (Cryptopals.GCM64MooreInterpolation.binarySubsetSumN
        (fun i => wordToField (candidates i)))) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 32,
        row.val < 16 →
          firstThirtyTwoCoordinates
            (wordToField (sourceWordMap (choices choice)
              (candidates candidate))) row = 0) ∧
      (∀ choice other : Fin 17,
        firstThirtyTwoCoordinates
          (wordToField (sourceWordMap (choices choice)
            (candidates (suffixSlot atLeastTwo other).1)))
          (suffixSlot atLeastTwo other).2 =
            if choice = other then 1 else 0) := by
  obtain ⟨fieldChoices, forced, signatures⟩ :=
    small_candidates_seventeen_suffix_effects
      atLeastTwo bound (fun i => wordToField (candidates i)) independent
  refine ⟨fun choice => sourceEdits bound (fieldChoices choice), ?_, ?_⟩
  · intro choice candidate row low
    rw [sourceEdits_match_smallEffect]
    exact forced choice candidate row low
  · intro choice other
    rw [sourceEdits_match_smallEffect]
    exact signatures choice other

end Cryptopals.GCM64EditPadding
