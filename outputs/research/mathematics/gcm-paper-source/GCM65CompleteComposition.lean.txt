import GCM64RetainedEdit
import PackedAffineLength65

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! The separate affine-length route followed by same-word optimized
recovery, a final fallback check and selection of the accepted result.
Both observation interpretations are visible; no affine success is assumed. -/
namespace Cryptopals.GCM65CompleteComposition

open GF128Rabin GCMLengthExtension
open GCM64CandidateBasis GCM64TerminalReadout
open PackedAffineUnique65 PackedAffineLength65
open GCM64SmallCandidateRank GCM64SourceProgress GCM64UniversalWordWindow

@[irreducible] def affineTweak : Nat :=
  (PackedAffineSolver.solve 2176 matrix (values lengthTarget)).getD 0

theorem affine_solved :
    PackedAffineSolver.solve 2176 matrix (values lengthTarget) = some affineTweak := by
  obtain ⟨value, accepted, _, _⟩ := computed_unique lengthTarget
  have decoded : affineTweak = value := by
    unfold affineTweak
    exact congrArg (fun result : Option Nat => result.getD 0) accepted
  exact accepted.trans (congrArg some decoded.symm)

theorem affine_bounded : affineTweak < 2 ^ 2176 :=
  PackedAffineSolver.accepted_bounded 2176 matrix (values lengthTarget) affineTweak affine_solved

theorem affine_equations : packedRowMap (decode affineTweak) = lengthTarget :=
  accepted_edits lengthTarget affineTweak affine_solved

theorem affine_unique (edits : Fin 17 → GF128Bit.Word)
    (solves : packedRowMap edits = lengthTarget) : edits = decode affineTweak :=
  packedRowMap_bijective.1 (solves.trans affine_equations.symm)

theorem affine_byte_target (full : List (List UInt8)) (half : List UInt8)
    (halfLength : half.length = 8) (fullLength : ∀ block ∈ full, block.length = 16)
    (output : Fin 17) (input : Fin 128) :
    packedRowMap (decode affineTweak) output input =
      lowCoordinate output (byteDifference pythonBlockToField (inputBitWord input) full half
        officialOldLengthBytes officialNewLengthBytes) ∧
    packedRowMap (decode affineTweak) output input =
      lowCoordinate output (byteDifference csharpBlockToField (inputBitWord input) full half
        officialOldLengthBytes officialNewLengthBytes) := by
  rw [affine_equations, python_length_target full half halfLength fullLength,
    csharp_length_target full half halfLength fullLength]
  exact ⟨rfl, rfl⟩

def affineResidual (actual : GF128Bit.Word) (edit : Nat) : GF128Bit.Word :=
  sourceWordMap (decode edit) actual ^^^
    GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) actual

noncomputable def lengthLinear (row : Fin 17) : GCMField →ₗ[ZMod 2] ZMod 2 :=
  (fieldBasis.coord ⟨row.val, by rw [GF128Polynomial.modulus_natDegree]; omega⟩).comp
    ({ toFun := fun value => wordToField (GF128Bit.blockToField 0x1FFFFC0) * value
       map_add' := by intros; exact mul_add _ _ _
       map_smul' := by
         intro scalar value
         exact mul_smul_comm _ _ _ } : GCMField →ₗ[ZMod 2] GCMField)

theorem lengthLinear_word (row : Fin 17) (actual : GF128Bit.Word) :
    lengthLinear row (wordToField actual) =
      lowCoordinate row (GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) actual) := by
  unfold lengthLinear
  change fieldBasis.coord _ (wordToField (GF128Bit.blockToField 0x1FFFFC0) * wordToField actual) = _
  rw [← word_multiply_refines_field, fieldCoordinate_eq_wordBit]
  rfl

noncomputable def residualLinear (edit : Nat) (row : Fin 17) : GCMField →ₗ[ZMod 2] ZMod 2 :=
  wordEffectLinear (decode edit) (liftSeventeenRow row) + lengthLinear row

theorem residualLinear_word (edit : Nat) (row : Fin 17) (actual : GF128Bit.Word) :
    residualLinear edit row (wordToField actual) = lowCoordinate row (affineResidual actual edit) := by
  rw [residualLinear, LinearMap.add_apply, wordEffectLinear_word, lengthLinear_word]
  change firstThirtyTwoCoordinates (wordToField (sourceWordMap (decode edit) actual))
      (liftSeventeenRow row) + _ = _
  rw [firstThirtyTwoCoordinates_restrict_seventeen, firstSeventeenCoordinates_eq_lowBits]
  exact (lowCoordinate_xor row _ _).symm

theorem affine_residual_linear_zero (row : Fin 17) : residualLinear affineTweak row = 0 := by
  apply bitBasis.ext
  intro input
  rw [bit_basis_word, residualLinear_word]
  have equation := congrFun (congrFun affine_equations row) input
  rw [packedRowMap_eq_bitMatrixMap] at equation
  change lowCoordinate row (sourceWordMap (decode affineTweak) (inputBitWord input)) =
    lowCoordinate row (GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0) (inputBitWord input)) at equation
  rw [affineResidual, lowCoordinate_xor, equation, CharTwo.add_self_eq_zero]
  rfl

theorem affine_forced_rows (actual : GF128Bit.Word) (row : Fin 17) :
    lowCoordinate row (affineResidual actual affineTweak) = 0 := by
  rw [← residualLinear_word, affine_residual_linear_zero]
  rfl

def AffineCorrect (actual : GF128Bit.Word) (observe : Nat → Bool) : Prop :=
  ∀ edit, edit < 2 ^ 2176 →
    (observe edit = true ↔ (affineResidual actual edit).setWidth 32 = 0)

structure Selection where
  key : GF128Bit.Word
  useAffine : Bool
  edit : Nat

structure Report where
  answer : Option Selection
  queries : Nat

def selectResult (tweak : Nat) (affine : Bool) (last : Nat)
    (answer : Option GF128Bit.Word) (accepted : Bool) : Option Selection :=
  if accepted then answer.map (fun key => ⟨key, affine, if affine then tweak else last⟩) else none

/-- Both routes issue the affine query, recover the word on the full-size
baseline and check its retained fallback edit. Affine success changes only
which already accepted result is returned. -/
def solveAt (tweak : Nat) (affineObserve observe : Nat → Bool) : Report :=
  let affine := affineObserve tweak
  let recovered := GCM64RetainedEdit.recover observe
  ⟨selectResult tweak affine recovered.lastEdit recovered.report.answer (observe recovered.lastEdit),
    recovered.report.queries + 2⟩

def solve (affineObserve observe : Nat → Bool) : Report := solveAt affineTweak affineObserve observe

def Valid (actual : GF128Bit.Word) (observe : Nat → Bool) (selection : Selection) : Prop :=
  selection.key = actual ∧ selection.edit < 2 ^ 2176 ∧
    if selection.useAffine then (affineResidual actual selection.edit).setWidth 32 = 0
    else selection.edit ≠ 0 ∧ observe selection.edit = true

def originalBytes : Nat := 16 * 2 ^ 17 - 8
def extendedBytes : Nat := 16 * 2 ^ 17

theorem extended_length_fresh : originalBytes ≠ extendedBytes := by decide +kernel

theorem selectResult_correct (tweak : Nat) (within : tweak < 2 ^ 2176)
    (actual : GF128Bit.Word) (observe : Nat → Bool) (affine : Bool) (last : Nat)
    (answer : Option GF128Bit.Word) (key : answer = some actual)
    (nonzero : last ≠ 0) (bounded : last < 2 ^ 2176) (accepted : observe last = true)
    (affineValid : affine = true → (affineResidual actual tweak).setWidth 32 = 0) :
    ∃ selection, selectResult tweak affine last answer (observe last) = some selection ∧
      Valid actual observe selection := by
  cases affine with
  | false =>
    refine ⟨⟨actual, false, last⟩, ?_, ?_⟩
    · simp only [selectResult, accepted, key, Option.map_some,
        Bool.false_eq_true, ↓reduceIte]
    · simp only [Valid, Bool.false_eq_true, ↓reduceIte]
      exact ⟨True.intro, bounded, nonzero, accepted⟩
  | true =>
    refine ⟨⟨actual, true, tweak⟩, ?_, ?_⟩
    · simp only [selectResult, accepted, key, Option.map_some, ↓reduceIte]
    · simp only [Valid, ↓reduceIte]
      exact ⟨True.intro, within, affineValid rfl⟩

theorem solveAt_correct (tweak : Nat) (within : tweak < 2 ^ 2176)
    (actual : GF128Bit.Word) (affineObserve observe : Nat → Bool)
    (correct : Correct actual observe) (affineCorrect : AffineCorrect actual affineObserve) :
    ∃ selection, (solveAt tweak affineObserve observe).answer = some selection ∧ Valid actual observe selection := by
  obtain ⟨nonzero, bounded, accepted⟩ := GCM64RetainedEdit.recover_valid_edit actual observe correct
  exact selectResult_correct tweak within actual observe (affineObserve tweak)
    (GCM64RetainedEdit.recover observe).lastEdit (GCM64RetainedEdit.recover observe).report.answer
    (GCM64RetainedEdit.recover_correct actual observe correct) nonzero bounded accepted
    (affineCorrect tweak within).mp

theorem solve_correct (actual : GF128Bit.Word) (affineObserve observe : Nat → Bool)
    (correct : Correct actual observe) (affineCorrect : AffineCorrect actual affineObserve) :
    ∃ selection, (solve affineObserve observe).answer = some selection ∧ Valid actual observe selection :=
  solveAt_correct affineTweak affine_bounded actual affineObserve observe correct affineCorrect

theorem solve_query_count (affineObserve observe : Nat → Bool) :
    (solve affineObserve observe).queries = (GCM64OptimizedController.recover observe).queries + 2 := by
  simp only [solve, solveAt, GCM64RetainedEdit.recover_report]

theorem solve_query_cap (affineObserve observe : Nat → Bool) :
    (solve affineObserve observe).queries ≤ 16646020 := by
  have cap := GCM64RetainedEdit.recover_query_cap observe
  change (GCM64RetainedEdit.recover observe).report.queries + 2 ≤ _
  omega

theorem selected_result_fresh (actual : GF128Bit.Word) (observe : Nat → Bool)
    (selection : Selection) (valid : Valid actual observe selection) :
    if selection.useAffine then originalBytes ≠ extendedBytes else selection.edit ≠ 0 := by
  cases selected : selection.useAffine with
  | false =>
    have checks : selection.edit ≠ 0 ∧ observe selection.edit = true := by
      simpa only [selected, Bool.false_eq_true, ↓reduceIte] using valid.2.2
    simpa only [selected, Bool.false_eq_true, ↓reduceIte] using checks.1
  | true => simpa only [selected, ↓reduceIte] using extended_length_fresh

def Bad (actual : GF128Bit.Word) (affineObserve observe : Nat → Bool) : Prop :=
  ¬∃ selection, (solve affineObserve observe).answer = some selection ∧ Valid actual observe selection

theorem whole_bad_event_empty
    (affineObservations observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual))
    (affineCorrect : ∀ actual, AffineCorrect actual (affineObservations actual)) :
    {actual | Bad actual (affineObservations actual) (observations actual)} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, Bad, not_not]
  exact solve_correct actual _ _ (correct actual) (affineCorrect actual)

end Cryptopals.GCM65CompleteComposition
