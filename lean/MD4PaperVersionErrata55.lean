import Solution4_30

set_option autoImplicit false
set_option Elab.async false

/-! Version-specific spec error in the scanned Japanese report: PDF page 3,
printed page 359, first line. The third-round additive constant is printed
as the fourth IV word, 0x10325476, rather than MD4's 0x6ed9eba1. -/
namespace Cryptopals.MD4PaperVersionErrata55

abbrev Word := BitVec 32

def printedThirdConstant : Word := 0x10325476

theorem printed_constant_is_fourth_iv_word :
    printedThirdConstant = MD4.initial[3] := by decide

theorem printed_constant_differs_from_md4 :
    printedThirdConstant ≠ (0x6ed9eba1 : Word) := by decide

theorem actual_zero_input_third_step :
    (MD4.roundStep (Vector.replicate 4 0) 2 0 (Vector.replicate 16 0))[1] =
      (0x6ed9eba1 : Word).rotateLeft 3 := by decide

theorem printed_constant_changes_third_step :
    (MD4.roundStep (Vector.replicate 4 0) 2 0 (Vector.replicate 16 0))[1] ≠
      printedThirdConstant.rotateLeft 3 := by decide

end Cryptopals.MD4PaperVersionErrata55
