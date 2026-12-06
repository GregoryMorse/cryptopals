import AffinePointWork
import Fault66FullWidthSourceCallBudget
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Reuse the already audited manual affine-addition bit-work model on the
challenge-66 prime field. This prices the mathematical point operation,
including the zero, vertical, tangent and secant branches. The current
Python/C# `Recover` routes still dispatch to their shared reference curve
implementations and require a manual-route adoption step. -/
namespace Cryptopals.Fault66CurveAdditionWork

def field : Nat := 233970423115425145524320034830162017933
instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using PrattField.published_field_prime_literal⟩

private abbrev Point :=
  (Cryptopals.AffinePointArithmetic.curve
    ((-95051 : Int) : ZMod field) (11279326 : ZMod field)).Point

theorem manual_curve_is_challenge_curve :
    (Cryptopals.AffinePointArithmetic.curve
      ((-95051 : Int) : ZMod field) (11279326 : ZMod field)) =
    Cryptopals.ConcreteCurve.curve 11279326 := by
  rfl

def addCost (left right : Point) : Nat :=
  Cryptopals.AffinePointWork.addition field (-95051)
    (11279326 : ZMod field) left right

theorem field_below_128_bits : field < 2 ^ 128 := by decide

theorem add_cost_le (left right : Point) :
    addCost left right ≤ Cryptopals.AffineArithmeticWork.additionBudget 128 := by
  have ha : |(-95051 : Int)| ≤ field := by decide
  exact Cryptopals.AffinePointWork.addition_bound
    field (-95051) (11279326 : ZMod field) 128
    field_below_128_bits ha left right

theorem addition_budget_exact :
    Cryptopals.AffineArithmeticWork.additionBudget 128 = 115332287 := by
  rw [Cryptopals.AffineArithmeticWork.addition_budget_polynomial]
  decide

theorem full_width_scan_addition_bit_work
    (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidates : prefixes.length ≤ 2 ^ 26 - 2) :
    Cryptopals.Fault66FullWidthSourceCallBudget.scanAdds 125 prefixes *
      Cryptopals.AffineArithmeticWork.additionBudget 128 ≤
      33151777828 * 115332287 := by
  have calls := (Cryptopals.Fault66FullWidthSourceCallBudget.full_width_scan_calls
    prefixes valid candidates).2
  have scaled := Nat.mul_le_mul_right
    (Cryptopals.AffineArithmeticWork.additionBudget 128) calls
  rw [addition_budget_exact] at scaled ⊢
  exact scaled

theorem full_width_scan_addition_numeric_ceiling
    (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidates : prefixes.length ≤ 2 ^ 26 - 2) :
    Cryptopals.Fault66FullWidthSourceCallBudget.scanAdds 125 prefixes *
      Cryptopals.AffineArithmeticWork.additionBudget 128 ≤
      3823470355019132636 := by
  have h := full_width_scan_addition_bit_work prefixes valid candidates
  have product : 33151777828 * 115332287 = 3823470355019132636 := by decide
  simpa only [product] using h

end Cryptopals.Fault66CurveAdditionWork
