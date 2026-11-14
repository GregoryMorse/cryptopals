import CompressionRequestProfiles
import CompressionSeparation

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionConcreteScores

open LZSS CompressionSuffixLayout CompressionConcreteSuffix CompressionRequestProfiles

def actualScore (cbc : Bool) (candidate : List Byte) : List Nat :=
  CompressionLengthModel.manualCandidateScore cbc alignments request marker candidate

theorem correct_candidate (depth : Nat) (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    candidateFor depth (correctByte depth) = secret.take depth := by
  have bound : depth - 1 < secret.length := by rw [exact_layout.2.1]; omega
  have split := List.take_succ_eq_append_getElem bound
  have index : depth - 1 + 1 = depth := by omega
  simpa only [index, candidateFor, correctByte, byteAt,
    List.getElem?_eq_getElem bound, Option.getD_some] using split.symm

theorem candidate_injective (depth : Nat) (left right : Byte) :
    candidateFor depth left = candidateFor depth right ↔ left = right := by
  simp [candidateFor]

theorem score_transport (cbc : Bool) (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    actualScore cbc (candidateFor depth candidate) =
      CompressionScore.manualScore (indexedProfile cbc depth candidate) := by
  have transport := congrArg CompressionScore.manualScore (profile_transport cbc depth candidate lower upper)
  simpa only [actualScore, CompressionLengthModel.manualCandidateScore,
    CompressionLengthModel.lengthProfile, CompressionLengthModel.rawProfile,
    List.map_map, Function.comp_def] using transport

theorem actual_score_strict (cbc : Bool) (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) (different : correctByte depth ≠ candidate)
    (admitted : ∀ alignment < 65, checkCell depth alignment = true) :
    actualScore cbc (secret.take depth) < actualScore cbc (candidateFor depth candidate) := by
  rw [← correct_candidate depth lower upper, score_transport cbc depth _ lower upper,
    score_transport cbc depth candidate lower upper]
  exact CompressionSeparation.total_strict_implies_score_strict _ _
    (profile_strict cbc depth candidate lower upper different admitted)

end Cryptopals.CompressionConcreteScores
