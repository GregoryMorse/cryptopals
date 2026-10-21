import GCM64ProjectedMapSurjective
import GCM64SmallCandidateRank
import Mathlib.LinearAlgebra.Basis.VectorSpace

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Restrict the source's universal 17-coordinate map to an arbitrary
independent authentication-key candidate subspace. -/
namespace Cryptopals.GCM64LargeCandidateRank

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension
open Cryptopals.GCM64ProjectedMapSurjective
open Cryptopals.GCM64SmallCandidateRank

private noncomputable def candidateSpan {n : ℕ}
    (candidates : Fin n → GCMField) :
    (Fin n → ZMod 2) →ₗ[ZMod 2] GCMField :=
  Fintype.linearCombination (ZMod 2) candidates

private theorem candidateSpan_injective {n : ℕ}
    (candidates : Fin n → GCMField)
    (independent : LinearIndependent (ZMod 2) candidates) :
    Function.Injective (candidateSpan candidates) := by
  intro left right equal
  have zero : candidateSpan candidates (left - right) = 0 := by
    rw [map_sub, equal, sub_self]
  have zeroSum : (∑ i : Fin n,
      (left i - right i) • candidates i) = 0 := by
    simpa [candidateSpan, Fintype.linearCombination_apply] using zero
  have each (i : Fin n) : left i - right i = 0 :=
    (Fintype.linearIndependent_iff.mp independent)
      (fun i => left i - right i) zeroSum i
  funext i
  exact sub_eq_zero.mp (each i)

private theorem candidateSpan_single {n : ℕ}
    (candidates : Fin n → GCMField) (i : Fin n) :
    candidateSpan candidates (Pi.single i 1) = candidates i := by
  simp [candidateSpan, Fintype.linearCombination_apply_single]

private noncomputable def targetMap {n : ℕ}
    (target : Fin 17 → Fin n → ZMod 2) :
    (Fin n → ZMod 2) →ₗ[ZMod 2] (Fin 17 → ZMod 2) where
  toFun coefficients := fun row =>
    ∑ i : Fin n, coefficients i * target row i
  map_add' left right := by
    funext row
    simp only [Pi.add_apply, add_mul, Finset.sum_add_distrib]
  map_smul' scalar coefficients := by
    funext row
    simp only [Pi.smul_apply, smul_eq_mul, RingHom.id_apply,
      mul_assoc, Finset.mul_sum]

private theorem targetMap_single {n : ℕ}
    (target : Fin 17 → Fin n → ZMod 2) (i : Fin n) (row : Fin 17) :
    targetMap target (Pi.single i 1) row = target row i := by
  classical
  simp [targetMap, Pi.single_apply]

theorem independent_candidates_projected_interpolation {n : ℕ}
    (candidates : Fin n → GCMField)
    (independent : LinearIndependent (ZMod 2) candidates)
    (target : Fin 17 → Fin n → ZMod 2) :
    ∃ coefficients : Fin 17 → GF128Bit.Word,
      ∀ row : Fin 17, ∀ candidate : Fin n,
        sourceProjectedLinear coefficients (candidates candidate) row =
          target row candidate := by
  let span := candidateSpan candidates
  have injective : Function.Injective span :=
    candidateSpan_injective candidates independent
  obtain ⟨retraction, retract⟩ :=
    span.exists_leftInverse_of_injective
      (LinearMap.ker_eq_bot.mpr injective)
  let desired := (targetMap target).comp retraction
  obtain ⟨coefficients, matched⟩ :=
    sourceProjectedLinear_surjective desired
  refine ⟨coefficients, ?_⟩
  intro row candidate
  have single : retraction (candidates candidate) =
      Pi.single candidate 1 := by
    have apply := congrArg
      (fun map : (Fin n → ZMod 2) →ₗ[ZMod 2] (Fin n → ZMod 2) =>
        map (Pi.single candidate 1)) retract
    simpa [LinearMap.comp_apply, span,
      candidateSpan_single] using apply
  rw [matched]
  change targetMap target (retraction (candidates candidate)) row = _
  rw [single, targetMap_single]

def firstSeventeenCandidate {n : ℕ} (atLeast : 17 ≤ n)
    (index : Fin 17) : Fin n :=
  ⟨index.val, by omega⟩

private def suffixRow : Fin 17 := ⟨16, by decide⟩

/-- Any independent candidate space of dimension at least seventeen has
a 17-edit window with sixteen forced rows and an identity matrix of
remaining effects on seventeen selected candidates. -/
theorem large_candidates_seventeen_suffix_effects {n : ℕ}
    (atLeast : 17 ≤ n) (candidates : Fin n → GCMField)
    (independent : LinearIndependent (ZMod 2) candidates) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 17,
        row.val < 16 →
          sourceProjectedLinear (choices choice)
            (candidates candidate) row = 0) ∧
      (∀ choice other : Fin 17,
        sourceProjectedLinear (choices choice)
          (candidates (firstSeventeenCandidate atLeast other))
          suffixRow = if choice = other then 1 else 0) := by
  classical
  let target (choice : Fin 17) (row : Fin 17)
      (candidate : Fin n) : ZMod 2 :=
    if row.val = 16 ∧ candidate.val = choice.val then 1 else 0
  have witness (choice : Fin 17) :=
    independent_candidates_projected_interpolation
      candidates independent (target choice)
  let choices (choice : Fin 17) := Classical.choose (witness choice)
  refine ⟨choices, ?_, ?_⟩
  · intro choice candidate row forced
    have cell := (Classical.choose_spec (witness choice)) row candidate
    have different : ¬ (row.val = 16 ∧ candidate.val = choice.val) := by
      intro same
      omega
    simpa [choices, target, different] using cell
  · intro choice other
    have cell := (Classical.choose_spec (witness choice)) suffixRow
      (firstSeventeenCandidate atLeast other)
    have same : (other.val = choice.val) ↔ (choice = other) := by
      constructor
      · intro equal
        exact Fin.ext equal.symm
      · intro equal
        exact congrArg Fin.val equal.symm
    simpa [choices, target, suffixRow, firstSeventeenCandidate, same]
      using cell

theorem source_words_large_candidates_seventeen_effects {n : ℕ}
    (atLeast : 17 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => wordToField (candidates i))) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 17,
        row.val < 16 →
          firstSeventeenCoordinates
            (wordToField (sourceWordMap (choices choice)
              (candidates candidate))) row = 0) ∧
      (∀ choice other : Fin 17,
        firstSeventeenCoordinates
          (wordToField (sourceWordMap (choices choice)
            (candidates (firstSeventeenCandidate atLeast other))))
          suffixRow = if choice = other then 1 else 0) := by
  obtain ⟨choices, forced, signatures⟩ :=
    large_candidates_seventeen_suffix_effects atLeast
      (fun i => wordToField (candidates i)) independent
  refine ⟨choices, ?_, ?_⟩
  · intro choice candidate row low
    rw [← sourceProjectedLinear_apply_word]
    exact forced choice candidate row low
  · intro choice other
    rw [← sourceProjectedLinear_apply_word]
    exact signatures choice other

/-- The high-dimensional window expressed in the hosts' full 32-bit tag
projection, with exactly the same forced-prefix convention as the low branch. -/
theorem source_words_large_candidates_full_tag_window {n : ℕ}
    (atLeast : 17 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => wordToField (candidates i))) :
    ∃ choices : Fin 17 → (Fin 17 → GF128Bit.Word),
      (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 32,
        row.val < 16 →
          firstThirtyTwoCoordinates
            (wordToField (sourceWordMap (choices choice)
              (candidates candidate))) row = 0) ∧
      (∀ choice other : Fin 17,
        firstThirtyTwoCoordinates
          (wordToField (sourceWordMap (choices choice)
            (candidates (firstSeventeenCandidate atLeast other))))
          (⟨16, by decide⟩ : Fin 32) =
            if choice = other then 1 else 0) := by
  obtain ⟨choices, forced, signatures⟩ :=
    source_words_large_candidates_seventeen_effects
      atLeast candidates independent
  refine ⟨choices, ?_, ?_⟩
  · intro choice candidate row low
    let row17 : Fin 17 := ⟨row.val, by omega⟩
    have bridge := firstThirtyTwoCoordinates_restrict_seventeen
      (wordToField (sourceWordMap (choices choice)
        (candidates candidate))) row17
    change firstThirtyTwoCoordinates
      (wordToField (sourceWordMap (choices choice)
        (candidates candidate))) row =
      firstSeventeenCoordinates
        (wordToField (sourceWordMap (choices choice)
          (candidates candidate))) row17 at bridge
    rw [bridge]
    exact forced choice candidate row17 low
  · intro choice other
    change firstThirtyTwoCoordinates
      (wordToField (sourceWordMap (choices choice)
        (candidates (firstSeventeenCandidate atLeast other))))
        (liftSeventeenRow suffixRow) = _
    rw [firstThirtyTwoCoordinates_restrict_seventeen]
    exact signatures choice other

end Cryptopals.GCM64LargeCandidateRank
