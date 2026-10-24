import LllRowReplay62

set_option autoImplicit false

/-! Reassemble bounded fragments without numerically normalizing a whole
long receipt in one kernel decision calculation. -/
namespace Cryptopals.LllRawReceiptComposition62

theorem split_join {α : Type} (values rest : List α) (count : Nat) :
    values.take count ++ (values.drop count ++ rest) = values ++ rest := by
  rw [← List.append_assoc, List.take_append_drop]

end Cryptopals.LllRawReceiptComposition62
