import CompressionConcreteCBC
import CompressionHeaderAdmission

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192

namespace Cryptopals.CompressionRequestProfiles

open LZSS CompressionSuffixLayout CompressionConcreteSuffix CompressionConcreteCBC

def request (payload : List Byte) : List Byte := headerFor payload.length ++ payload

def candidateFor (depth : Nat) (candidate : Byte) : List Byte :=
  secret.take (depth - 1) ++ [candidate]

def rawAt (depth : Nat) (candidate : Byte) (alignment : Nat) : Nat :=
  (compress (inputFor depth alignment candidate)).length

def indexedProfile (cbc : Bool) (depth : Nat) (candidate : Byte) : List Nat :=
  (List.range 65).map fun alignment =>
    if cbc then CompressionOracle.paddedLength (rawAt depth candidate alignment)
    else rawAt depth candidate alignment

theorem alignment_enumeration :
    (List.range 65).map (fun index => alignments[index]?.getD []) = alignments := by
  have count := exact_layout.2.2.2.2.2.2.1
  apply List.ext_getElem
  · simpa only [List.length_map, List.length_range] using count.symm
  · intro index leftBound rightBound
    simp only [List.getElem_map, List.getElem_range, List.getElem?_eq_getElem rightBound,
      Option.getD_some]

theorem candidate_length (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) : (candidateFor depth candidate).length = depth := by
  have count := exact_layout.2.1
  simp only [candidateFor, List.length_append, List.length_take, List.length_singleton, count]
  omega

theorem request_input (depth alignment : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    request (alignments[alignment]?.getD [] ++ marker ++ candidateFor depth candidate) =
      inputFor depth alignment candidate := by
  have count := candidate_length depth candidate lower upper
  unfold request
  simp only [List.length_append]
  rw [count]
  simp only [candidateFor, inputFor, List.append_assoc]

theorem profile_transport (cbc : Bool) (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    alignments.map (fun alignment =>
      let length := (compress (request (alignment ++ marker ++ candidateFor depth candidate))).length
      if cbc then CompressionOracle.paddedLength length else length) =
      indexedProfile cbc depth candidate := by
  rw [← alignment_enumeration, List.map_map]
  apply List.map_congr_left
  intro alignment _
  simp only [Function.comp_apply, request_input depth alignment candidate lower upper,
    rawAt]

theorem raw_profile_gap (depth : Nat) (candidate : Byte)
    (different : correctByte depth ≠ candidate)
    (admitted : ∀ alignment < 65, checkCell depth alignment = true) :
    (indexedProfile false depth (correctByte depth)).sum + 130 =
      (indexedProfile false depth candidate).sum := by
  have gap := CompressionSuffixGap.raw_sum_gap (List.range 65)
    (rawAt depth (correctByte depth)) (rawAt depth candidate)
    (fun alignment member => checked_cell_gap depth alignment candidate different
      (admitted alignment (List.mem_range.mp member)))
  simpa only [indexedProfile, Bool.false_eq_true, ite_false, List.length_range] using gap

theorem padded_profile_strict (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) (different : correctByte depth ≠ candidate)
    (admitted : ∀ alignment < 65, checkCell depth alignment = true) :
    (indexedProfile true depth (correctByte depth)).sum <
      (indexedProfile true depth candidate).sum := by
  have headers := CompressionHeaderAdmission.exact_headers depth lower upper
  have crossing := four_or_twelve_crosses depth lower upper
    (admitted 4 (by omega)) headers.1 (admitted 12 (by omega)) headers.2
  have interior : ∃ alignment ∈ List.range 65, rawAt depth (correctByte depth) alignment % 16 = 14 := by
    obtain ⟨alignment, present, boundary⟩ := crossing
    refine ⟨alignment, List.mem_range.mpr ?_, boundary⟩
    have small : alignment = 4 ∨ alignment = 12 := by simpa using present
    omega
  have gap := CompressionSuffixGap.padded_sum_strict (List.range 65)
    (rawAt depth (correctByte depth)) (rawAt depth candidate)
    (fun alignment member => checked_cell_gap depth alignment candidate different
      (admitted alignment (List.mem_range.mp member))) interior
  simpa only [indexedProfile, ite_true] using gap

theorem profile_strict (cbc : Bool) (depth : Nat) (candidate : Byte)
    (lower : 1 ≤ depth) (upper : depth ≤ 44) (different : correctByte depth ≠ candidate)
    (admitted : ∀ alignment < 65, checkCell depth alignment = true) :
    (indexedProfile cbc depth (correctByte depth)).sum <
      (indexedProfile cbc depth candidate).sum := by
  cases cbc with
  | false => have gap := raw_profile_gap depth candidate different admitted; omega
  | true => exact padded_profile_strict depth candidate lower upper different admitted

end Cryptopals.CompressionRequestProfiles
