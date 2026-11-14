import CompressionSuffixReplacement
import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionConcreteSuffix

open LZSS CompressionSuffixReplacement CompressionSuffixLayout

def prefixFor (depth alignment : Nat) : List Byte :=
  let prefixBytes := alignments[alignment]?.getD []
  let payloadLength := prefixBytes.length + marker.length + depth
  headerFor payloadLength ++ prefixBytes ++ marker ++ secret.take (depth - 1)

def correctByte (depth : Nat) : Byte := byteAt secret (depth - 1)

def checkCell (depth alignment : Nat) : Bool :=
  checkAdmitted (inputFor depth alignment (correctByte depth)) (boundaryFor depth alignment) 44

theorem input_is_replacement (depth alignment : Nat) (candidate : Byte) :
    inputFor depth alignment candidate = prefixFor depth alignment ++ [candidate] := by
  simp [inputFor, prefixFor, List.append_assoc]

theorem checked_cell_gap (depth alignment : Nat) (candidate : Byte)
    (different : correctByte depth ≠ candidate) (accepted : checkCell depth alignment = true) :
    (compress (inputFor depth alignment (correctByte depth))).length + 2 =
      (compress (inputFor depth alignment candidate)).length := by
  have actual : checkAdmitted (prefixFor depth alignment ++ [correctByte depth])
      (boundaryFor depth alignment) 44 = true := by
    simpa only [checkCell, input_is_replacement] using accepted
  simpa only [input_is_replacement] using checked_replacement_two_byte_gap
    (prefixFor depth alignment) (correctByte depth) candidate (boundaryFor depth alignment) 44 different actual

end Cryptopals.CompressionConcreteSuffix
