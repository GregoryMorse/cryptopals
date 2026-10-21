import Solution7_49

/-! A chosen JavaScript prefix can be bridged into the published CBC-MAC chain. -/
namespace Cryptopals.CBCMACJavaScript
open Cryptopals.CBC Cryptopals.CBCMACForgery

theorem bridge_input_equals_original (prefixTag originalFirst : Block) :
    xorBlock (xorBlock prefixTag originalFirst) prefixTag = originalFirst := by
  rw [xorBlock_comm prefixTag originalFirst, xorBlock_twice]

theorem equal_state_equal_suffix_tag (compress : Block → Block → Block)
    (state : Block) (suffix : List Block) :
    foldMac compress state suffix = foldMac compress state suffix := rfl

theorem collision_after_bridge (compress : Block → Block → Block)
    (zero prefixTag originalFirst firstTag : Block) (prefixBlocks suffix : List Block)
    (prefixEnds : foldMac compress zero prefixBlocks = prefixTag)
    (bridgeStep : compress prefixTag (xorBlock prefixTag originalFirst) = firstTag) :
    foldMac compress zero (prefixBlocks ++ xorBlock prefixTag originalFirst :: suffix) =
      foldMac compress firstTag suffix := by
  rw [foldMac_append, prefixEnds]
  simp [foldMac, bridgeStep]

def run : IO Unit := IO.println "CBC-MAC JavaScript collision: bridge rejoins the original chain"
end Cryptopals.CBCMACJavaScript
