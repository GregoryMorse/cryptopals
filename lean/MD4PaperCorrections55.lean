import Solution7_55

set_option autoImplicit false

namespace Cryptopals.MD4PaperCorrections55

open MD4Collision

/-- In the c2 update F(d2,a2,b1), changing the selector is harmless
exactly when a2 and b1 agree. The variable b2 is not an input here. -/
theorem c2_selector_independent_iff (a2 b1 : Bool) :
    (∀ old new, fBit old a2 b1 = fBit new a2 b1) ↔ a2 = b1 := by
  cases a2 <;> cases b1 <;> decide

theorem c2_selector_preserved (old new a2 b1 : Bool) (shield : a2 = b1) :
    fBit old a2 b1 = fBit new a2 b1 :=
  (c2_selector_independent_iff a2 b1).2 shield old new

/-- Equality with b2, as stated in the short English prose, does not
supply the selector shield printed in that same version's Table 3. -/
theorem english_b2_shield_counterexample :
    (false : Bool) = false ∧ fBit false false true ≠ fBit true false true := by
  decide

theorem nominal_paper_steps : 48 + 26 + 13 + 24 = 111 := by decide

/-- The long paper also leaves a 'few steps' term. Do not erase it when
turning its informal average-work statement into exact arithmetic. -/
theorem complete_paper_ledger (overhead : Nat) :
    48 + 26 + 13 + 24 + overhead < 3 * 48 ↔ overhead < 33 := by omega

theorem complete_paper_ledger_le (overhead : Nat) :
    48 + 26 + 13 + 24 + overhead ≤ 3 * 48 ↔ overhead ≤ 33 := by omega

end Cryptopals.MD4PaperCorrections55
