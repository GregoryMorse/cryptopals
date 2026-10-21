import GCM64MooreInterpolation
import GCM65WordBasis

set_option autoImplicit false
set_option maxRecDepth 10000

/-! For at most seventeen independent authentication-key candidates, the
shifted Moore edit words can prescribe every bit of every 32-bit visible
tag independently. This supplies the low-dimensional rank half of the
Challenge 64 fallback argument before padding the word vector to 17 blocks. -/
namespace Cryptopals.GCM64SmallCandidateRank

open Cryptopals.GF128Rabin Cryptopals.GCMLengthExtension
open Cryptopals.GCM64MooreInterpolation
open Module

private local instance : CharP GCMField 2 :=
  charP_of_injective_algebraMap' (ZMod 2) 2

private def index32 (i : Fin 32) :
    Fin GF128Polynomial.modulus.natDegree :=
  ⟨i.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩

private theorem index32_injective : Function.Injective index32 := by
  intro i j equal
  exact Fin.ext (congrArg
    (fun value : Fin GF128Polynomial.modulus.natDegree => value.val) equal)

noncomputable def firstThirtyTwoCoordinates (value : GCMField) :
    Fin 32 → ZMod 2 :=
  fun i => fieldBasis.coord (index32 i) value

theorem firstThirtyTwoCoordinates_surjective :
    Function.Surjective firstThirtyTwoCoordinates := by
  intro output
  refine ⟨∑ i : Fin 32, output i • fieldBasis (index32 i), ?_⟩
  funext j
  simp only [firstThirtyTwoCoordinates, map_sum, map_smul,
    Basis.coord_apply]
  simp [Finsupp.single_apply, index32_injective.eq_iff]

theorem firstThirtyTwoCoordinates_word_bit
    (word : GF128Bit.Word) (row : Fin 32) :
    firstThirtyTwoCoordinates (wordToField word) row =
      GF128Polynomial.bitCoeff (word.getLsbD row.val) := by
  exact fieldCoordinate_eq_wordBit word (index32 row)

theorem firstThirtyTwoCoordinates_add (left right : GCMField) :
    firstThirtyTwoCoordinates (left + right) =
      firstThirtyTwoCoordinates left + firstThirtyTwoCoordinates right := by
  funext row
  exact map_add (fieldBasis.coord (index32 row)) left right

def liftSeventeenRow (row : Fin 17) : Fin 32 :=
  ⟨row.val, by omega⟩

theorem firstThirtyTwoCoordinates_restrict_seventeen
    (value : GCMField) (row : Fin 17) :
    firstThirtyTwoCoordinates value (liftSeventeenRow row) =
      firstSeventeenCoordinates value row := by
  obtain ⟨word, rfl⟩ := wordToField_bijective.2 value
  rw [firstThirtyTwoCoordinates_word_bit,
    firstSeventeenCoordinates_eq_lowBits]
  rfl

theorem independent_candidates_full_tag_interpolation {n : ℕ}
    (positive : 0 < n) (basis : Fin n → GCMField)
    (independent : Function.Injective (binarySubsetSumN basis))
    (target : Fin n → Fin 32 → ZMod 2) :
    ∃ coefficients : Fin n → GCMField,
      ∀ i : Fin n,
        firstThirtyTwoCoordinates
          (∑ j : Fin n,
            coefficients j * basis i ^ (2 ^ (j.val + 1))) = target i := by
  exact shiftedMooreObservable_surjective positive basis independent
    firstThirtyTwoCoordinates firstThirtyTwoCoordinates_surjective target

noncomputable def smallEffect {n : ℕ} (coefficients basis : Fin n → GCMField)
    (candidate : Fin n) : Fin 32 → ZMod 2 :=
  firstThirtyTwoCoordinates
    (∑ j : Fin n,
      coefficients j * basis candidate ^ (2 ^ (j.val + 1)))

def suffixSlot {n : ℕ} (atLeastTwo : 2 ≤ n)
    (index : Fin 17) : Fin n × Fin 32 :=
  if low : index.val < 16 then
    (⟨0, by omega⟩, ⟨16 + index.val, by omega⟩)
  else
    (⟨1, by omega⟩, ⟨16, by omega⟩)

private theorem suffixSlot_row (n : ℕ) (atLeastTwo : 2 ≤ n)
    (index : Fin 17) :
    16 ≤ (suffixSlot atLeastTwo index).2.val := by
  unfold suffixSlot
  split_ifs <;> simp

private theorem suffixSlot_injective {n : ℕ} (atLeastTwo : 2 ≤ n) :
    Function.Injective (suffixSlot atLeastTwo) := by
  intro left right equal
  by_cases leftLow : left.val < 16
  · by_cases rightLow : right.val < 16
    · have row := congrArg (fun slot : Fin n × Fin 32 => slot.2.val) equal
      simp [suffixSlot, leftLow, rightLow] at row
      exact Fin.ext (by omega)
    · have candidate := congrArg
        (fun slot : Fin n × Fin 32 => slot.1.val) equal
      simp [suffixSlot, leftLow, rightLow] at candidate
  · by_cases rightLow : right.val < 16
    · have candidate := congrArg
        (fun slot : Fin n × Fin 32 => slot.1.val) equal
      simp [suffixSlot, leftLow, rightLow] at candidate
    · exact Fin.ext (by omega)

/-- In the low-dimensional word model, 17 edits zero the first sixteen
visible tag rows on every candidate yet have independent remaining effects.
The bound `n ≤ 17` is the available edit-word budget; embedding the `n`
coefficients into the hosts' fixed 17-word array is a separate refinement. -/
theorem small_candidates_seventeen_suffix_effects {n : ℕ}
    (atLeastTwo : 2 ≤ n) (_atMostSeventeen : n ≤ 17)
    (basis : Fin n → GCMField)
    (independent : Function.Injective (binarySubsetSumN basis)) :
    ∃ choices : Fin 17 → (Fin n → GCMField),
      (∀ choice : Fin 17, ∀ candidate : Fin n, ∀ row : Fin 32,
        row.val < 16 → smallEffect (choices choice) basis candidate row = 0) ∧
      (∀ choice other : Fin 17,
        smallEffect (choices choice) basis
          (suffixSlot atLeastTwo other).1
          (suffixSlot atLeastTwo other).2 =
            if choice = other then 1 else 0) := by
  classical
  let target (choice : Fin 17) (candidate : Fin n)
      (row : Fin 32) : ZMod 2 :=
    if (candidate, row) = suffixSlot atLeastTwo choice then 1 else 0
  have witness (choice : Fin 17) :=
    independent_candidates_full_tag_interpolation
      (by omega : 0 < n) basis independent (target choice)
  let choices (choice : Fin 17) := Classical.choose (witness choice)
  refine ⟨choices, ?_, ?_⟩
  · intro choice candidate row forced
    have effect := congrFun (Classical.choose_spec (witness choice) candidate) row
    have different : (candidate, row) ≠ suffixSlot atLeastTwo choice := by
      intro equal
      have rowEqual := congrArg
        (fun slot : Fin n × Fin 32 => slot.2.val) equal
      have high := suffixSlot_row n atLeastTwo choice
      change row.val = (suffixSlot atLeastTwo choice).2.val at rowEqual
      omega
    simpa [smallEffect, choices, target, different] using effect
  · intro choice other
    have effect := congrFun
      (Classical.choose_spec (witness choice)
        (suffixSlot atLeastTwo other).1)
      (suffixSlot atLeastTwo other).2
    have same : (suffixSlot atLeastTwo other =
        suffixSlot atLeastTwo choice) ↔ choice = other := by
      constructor
      · intro equal
        exact (suffixSlot_injective atLeastTwo equal).symm
      · intro equal
        rw [equal]
    simpa only [smallEffect, choices, target, same] using effect

end Cryptopals.GCM64SmallCandidateRank
