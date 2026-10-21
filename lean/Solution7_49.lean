import Solution2_10

/-! CBC-MAC protocol failures: transmitted IVs and unframed variable-length messages. -/
namespace Cryptopals.CBCMACForgery
open Cryptopals.CBC

def foldMac (compress : Block → Block → Block) (state : Block) (blocks : List Block) : Block :=
  blocks.foldl compress state

theorem variable_iv_preserves_first_input (original replacement iv : Block) :
    xorBlock replacement (xorBlock iv (xorBlock original replacement)) = xorBlock original iv := by
  apply Vector.ext
  intro index bound
  simp only [xorBlock, Vector.getElem_zipWith]
  ac_nf0
  rw [← BitVec.xor_assoc replacement[index] replacement[index] iv[index]]
  rw [BitVec.xor_self, BitVec.zero_xor]

theorem foldMac_append (compress : Block → Block → Block) (state : Block)
    (left right : List Block) :
    foldMac compress state (left ++ right) =
      foldMac compress (foldMac compress state left) right := by
  exact List.foldl_append

theorem bridge_recreates_controlled_state (encrypt : Block → Block) (victimTag first zero : Block)
    (zeroNeutral : xorBlock first zero = first) :
    encrypt (xorBlock (xorBlock first victimTag) victimTag) = encrypt (xorBlock first zero) := by
  rw [xorBlock_twice, zeroNeutral]

theorem length_extension_reuses_tag (compress : Block → Block → Block)
    (zero victimTag bridge controlledFirstTag : Block) (victim suffix : List Block)
    (victimEnds : foldMac compress zero victim = victimTag)
    (bridgeStep : compress victimTag bridge = controlledFirstTag) :
    foldMac compress zero (victim ++ bridge :: suffix) =
      foldMac compress controlledFirstTag suffix := by
  rw [foldMac_append, victimEnds]
  simp [foldMac, bridgeStep]

def run : IO Unit := IO.println "CBC-MAC: compensated IV and length-extension equations proved"
end Cryptopals.CBCMACForgery
