import GCM64PackedEdit

/-! The actual packed dependency rows used by Challenge 65 have trivial
homogeneous kernel when their 2,176 bits represent seventeen editable words.
This joins the source-shaped row and dot loops to the word-level Moore proof. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64PackedEdit
open Cryptopals.GCM64SmallCandidateRank
open Cryptopals.GCM64UniversalWordWindow

set_option maxRecDepth 10000

theorem packed_homogeneous_rows_detect_edits
    (edits : Fin 17 → GF128Bit.Word)
    (zeroRows : ∀ output : Fin 17, ∀ input : Fin 128,
      ((manualPackedDot 2176
        (candidateEquation (liftSeventeenRow output)
          (inputBitWord input).toNat)
        (packEdits edits) : Nat) : ZMod 2) = 0) :
    ∀ power, edits power = 0 := by
  apply sourceWordMap_bit_matrix_full_rank edits
  intro output input
  have rowZero := zeroRows output input
  have source := packed_edit_effect edits (inputBitWord input)
    (liftSeventeenRow output)
  rw [rowZero] at source
  change 0 = firstThirtyTwoCoordinates
    (wordToField (sourceWordMap edits (inputBitWord input)))
      (liftSeventeenRow output) at source
  rw [firstThirtyTwoCoordinates_restrict_seventeen,
    firstSeventeenCoordinates_eq_lowBits] at source
  exact source.symm

theorem packed_homogeneous_rows_trivial
    (edits : Fin 17 → GF128Bit.Word)
    (zeroRows : ∀ output : Fin 17, ∀ input : Fin 128,
      ((manualPackedDot 2176
        (candidateEquation (liftSeventeenRow output)
          (inputBitWord input).toNat)
        (packEdits edits) : Nat) : ZMod 2) = 0) :
    packEdits edits = 0 := by
  have allZero := packed_homogeneous_rows_detect_edits edits zeroRows
  have editsZero : edits = fun _ => 0 := by
    funext power
    exact allZero power
  rw [editsZero]
  simpa [packEdits] using packBooleanRow_false 2176

/-- The source-shaped 2,176-bit packed row operator, arranged as seventeen
visible output coordinates for each of the 128 key-basis inputs. -/
def packedRowMap (edits : Fin 17 → GF128Bit.Word) :
    Fin 17 → Fin 128 → ZMod 2 :=
  fun output input =>
    ((manualPackedDot 2176
      (candidateEquation (liftSeventeenRow output)
        (inputBitWord input).toNat)
      (packEdits edits) : Nat) : ZMod 2)

theorem packedRowMap_eq_bitMatrixMap
    (edits : Fin 17 → GF128Bit.Word) :
    packedRowMap edits = bitMatrixMap edits := by
  funext output input
  unfold packedRowMap bitMatrixMap
  rw [packed_edit_effect]
  change firstThirtyTwoCoordinates
    (wordToField (sourceWordMap edits (inputBitWord input)))
      (liftSeventeenRow output) =
    lowCoordinate output
      (sourceWordMap edits (inputBitWord input))
  rw [firstThirtyTwoCoordinates_restrict_seventeen,
    firstSeventeenCoordinates_eq_lowBits]

theorem packedRowMap_bijective : Function.Bijective packedRowMap := by
  have same : packedRowMap = bitMatrixMap := by
    funext edits
    exact packedRowMap_eq_bitMatrixMap edits
  rw [same]
  exact bitMatrixMap_bijective

/-- Every affine target has exactly one seventeen-word tweak in the packed
host row model. This is the mathematical existence and uniqueness statement
behind the Challenge 65 square solve. -/
theorem packed_affine_target_unique
    (target : Fin 17 → Fin 128 → ZMod 2) :
    ∃! edits : Fin 17 → GF128Bit.Word, packedRowMap edits = target := by
  obtain ⟨edits, matching⟩ := packedRowMap_bijective.2 target
  refine ⟨edits, matching, ?_⟩
  intro other otherMatching
  exact packedRowMap_bijective.1 (otherMatching.trans matching.symm)

def packedFin (edits : Fin 17 → GF128Bit.Word) : Fin (2 ^ 2176) :=
  ⟨packEdits edits, packEdits_lt edits⟩

theorem packedFin_bijective : Function.Bijective packedFin := by
  apply (Fintype.bijective_iff_injective_and_card packedFin).2
  constructor
  · intro left right same
    exact packEdits_injective (congrArg Fin.val same)
  · have wordCard : Fintype.card GF128Bit.Word = 2 ^ 128 := by
      rw [← Nat.card_eq_fintype_card]
      exact GF128Rabin.word_cardinality
    simp only [Fintype.card_fun, Fintype.card_fin, wordCard]
    rw [← pow_mul]

/-- The square affine row system has exactly one bounded host integer tweak,
not merely one abstract word tuple. -/
theorem packed_affine_integer_unique
    (target : Fin 17 → Fin 128 → ZMod 2) :
    ∃! tweak : Fin (2 ^ 2176),
      ∀ output : Fin 17, ∀ input : Fin 128,
        ((manualPackedDot 2176
          (candidateEquation (liftSeventeenRow output)
            (inputBitWord input).toNat)
          tweak.val : Nat) : ZMod 2) = target output input := by
  obtain ⟨edits, matching, unique⟩ := packed_affine_target_unique target
  refine ⟨packedFin edits, ?_, ?_⟩
  · intro output input
    exact congrFun (congrFun matching output) input
  · intro other otherMatching
    obtain ⟨otherEdits, rfl⟩ := packedFin_bijective.2 other
    have otherMap : packedRowMap otherEdits = target := by
      funext output input
      exact otherMatching output input
    exact congrArg packedFin (unique otherEdits otherMap)

end Cryptopals.GCMLengthExtension
