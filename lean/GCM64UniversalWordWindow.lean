import GCM64EditPadding
import GCM64LargeCandidateRank

set_option autoImplicit false

/-! Universal word-level progress window for the fixed sixteen-bit
Challenge 64 fallback. The remaining proof obligation is to identify the
hosts' packed integer dependency rows with these source-shaped word effects. -/
namespace Cryptopals.GCM64UniversalWordWindow

open Cryptopals.GF128Rabin
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64MooreInterpolation
open Cryptopals.GCM64SmallCandidateRank
open Cryptopals.GCM64EditPadding
open Cryptopals.GCM64LargeCandidateRank

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

noncomputable def wordEffect
    (edits : Fin 17 → GF128Bit.Word) (candidate : GF128Bit.Word) :
    Fin 32 → ZMod 2 :=
  firstThirtyTwoCoordinates (wordToField (sourceWordMap edits candidate))

theorem wordEffect_xor_edits
    (left right : Fin 17 → GF128Bit.Word)
    (candidate : GF128Bit.Word) :
    wordEffect (fun i => left i ^^^ right i) candidate =
      wordEffect left candidate + wordEffect right candidate := by
  unfold wordEffect
  rw [sourceWordMap_xor_coefficients, word_xor_refines_field,
    firstThirtyTwoCoordinates_add]

/-- Every independent candidate basis of dimension at least two admits
seventeen source-shaped edits. All sixteen forced bits vanish on every
candidate, while seventeen selected suffix cells form the identity matrix.
The two mathematical branches are Moore interpolation for dimensions 2–17
and the full 2,176-coordinate map for dimensions at least 18. -/
theorem universal_seventeen_effect_window {n : ℕ}
    (atLeastTwo : 2 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => wordToField (candidates i))) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      ∃ slots : Fin 17 → Fin n × Fin 32,
        (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 32,
          row.val < 16 →
            wordEffect (choices choice) (candidates candidate) row = 0) ∧
        (∀ choice other : Fin 17,
          wordEffect (choices choice)
            (candidates (slots other).1) (slots other).2 =
              if choice = other then 1 else 0) := by
  by_cases small : n ≤ 17
  · have binaryIndependent : Function.Injective
        (binarySubsetSumN (fun i => wordToField (candidates i))) :=
      binarySubsetSumN_injective_of_linearIndependent
        (fun i => wordToField (candidates i)) independent
    obtain ⟨choices, forced, signatures⟩ :=
      source_words_small_candidates_seventeen_effects
        atLeastTwo small candidates binaryIndependent
    refine ⟨choices, suffixSlot atLeastTwo, ?_, ?_⟩
    · intro choice candidate row low
      exact forced choice candidate row low
    · intro choice other
      exact signatures choice other
  · have large : 17 ≤ n := by omega
    obtain ⟨choices, forced, signatures⟩ :=
      source_words_large_candidates_full_tag_window
        large candidates independent
    let slots (index : Fin 17) : Fin n × Fin 32 :=
      (firstSeventeenCandidate large index, ⟨16, by decide⟩)
    refine ⟨choices, slots, ?_, ?_⟩
    · intro choice candidate row low
      exact forced choice candidate row low
    · intro choice other
      exact signatures choice other

end Cryptopals.GCM64UniversalWordWindow
