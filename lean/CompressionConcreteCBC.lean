import CompressionConcreteSuffix
import CompressionLiteralAlignment
import CompressionHeaderFormula

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionConcreteCBC

open LZSS CompressionPrefixBarrier CompressionSuffixReplacement CompressionSuffixLayout
open CompressionConcreteSuffix CompressionLiteralAlignment

def headerForCell (depth alignment : Nat) : List Byte :=
  let prefixBytes := alignments[alignment]?.getD []
  headerFor (prefixBytes.length + marker.length + depth)

def checkHeaderCell (depth alignment : Nat) : Bool :=
  checkHeaderAdmitted (inputFor depth alignment (correctByte depth)) (headerForCell depth alignment).length
    (boundaryFor depth alignment)

theorem header_is_prefix (depth alignment : Nat) :
    SameBefore (inputFor depth alignment (correctByte depth)) (headerForCell depth alignment)
      (headerForCell depth alignment).length := by
  intro index within
  let prefixBytes := alignments[alignment]?.getD []
  let payloadLength := prefixBytes.length + marker.length + depth
  simpa only [inputFor, headerForCell, prefixBytes, payloadLength, List.append_assoc] using
    byte_at_append_prefix (headerFor payloadLength)
      (prefixBytes ++ marker ++ secret.take (depth - 1) ++ [correctByte depth]) index within

theorem checked_header_cell_length (depth alignment : Nat)
    (suffix : checkCell depth alignment = true) (header : checkHeaderCell depth alignment = true) :
    (compress (inputFor depth alignment (correctByte depth))).length =
      (compress (headerForCell depth alignment)).length + 2 * (alignments[alignment]?.getD []).length + 2 := by
  have admitted := checked_admitted _ _ 44 suffix
  have admittedHeader := checked_header_admitted _ _ _ header
  have formula := header_and_literals_length (inputFor depth alignment (correctByte depth))
    (headerForCell depth alignment) (headerForCell depth alignment).length (boundaryFor depth alignment) 44
    rfl (header_is_prefix depth alignment) admittedHeader.1 admitted admittedHeader.2.1 admittedHeader.2.2
  have offset : boundaryFor depth alignment - (headerForCell depth alignment).length =
      (alignments[alignment]?.getD []).length := by simp [boundaryFor, headerForCell]
  simpa only [offset] using formula

theorem alignment_four_length : (alignments[4]?.getD []).length = 4 := by decide +kernel

theorem alignment_twelve_length : (alignments[12]?.getD []).length = 12 := by decide +kernel

theorem header_four_formula (depth : Nat) (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    (compress (headerForCell depth 4)).length = if (depth + 14) % 10 = 1 then 224 else 228 := by
  have markerLength := CompressionSuffixLayout.exact_layout.2.2.2.2.1
  simp only [headerForCell, alignment_four_length, markerLength]
  change (compress (headerFor (14 + depth))).length = _
  rw [Nat.add_comm 14 depth]
  exact CompressionHeaderFormula.exact_header (depth + 14) (by omega) (by omega)

theorem header_twelve_formula (depth : Nat) (lower : 1 ≤ depth) (upper : depth ≤ 44) :
    (compress (headerForCell depth 12)).length = if (depth + 22) % 10 = 1 then 224 else 228 := by
  have markerLength := CompressionSuffixLayout.exact_layout.2.2.2.2.1
  simp only [headerForCell, alignment_twelve_length, markerLength]
  change (compress (headerFor (22 + depth))).length = _
  rw [Nat.add_comm 22 depth]
  exact CompressionHeaderFormula.exact_header (depth + 22) (by omega) (by omega)

theorem four_or_twelve_crosses (depth : Nat) (lower : 1 ≤ depth) (upper : depth ≤ 44)
    (suffixFour : checkCell depth 4 = true) (headerFour : checkHeaderCell depth 4 = true)
    (suffixTwelve : checkCell depth 12 = true) (headerTwelve : checkHeaderCell depth 12 = true) :
    ∃ alignment ∈ [4, 12], (compress (inputFor depth alignment (correctByte depth))).length % 16 = 14 := by
  have four := checked_header_cell_length depth 4 suffixFour headerFour
  have twelve := checked_header_cell_length depth 12 suffixTwelve headerTwelve
  rw [header_four_formula depth lower upper, alignment_four_length] at four
  rw [header_twelve_formula depth lower upper, alignment_twelve_length] at twelve
  by_cases exceptional : (depth + 14) % 10 = 1
  · have ordinary : (depth + 22) % 10 ≠ 1 := by omega
    refine ⟨12, by simp, ?_⟩
    simp only [ordinary, ite_false] at twelve
    rw [twelve]
  · refine ⟨4, by simp, ?_⟩
    simp only [exceptional, ite_false] at four
    rw [four]

end Cryptopals.CompressionConcreteCBC
