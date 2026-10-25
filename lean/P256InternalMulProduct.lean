import P256InternalMulRowArithmetic

set_option autoImplicit false

/-! The entire 97-instruction product prefix computes the full eight-word
integer product, for every bounded input pair and arbitrary unused entry
registers/flags. The unconsumed high input words are explicitly accounted for. -/
namespace Cryptopals.P256InternalMulProduct

open WordRegisterMachine P256CarryLimb P256InternalMulRows P256InternalMulRowArithmetic

def normalized (bank : Bank) : Bank := row3 (row2 (row1 (row0 bank)))
def code : List Instruction := P256InternalMulProgram.row0 ++ P256InternalMulProgram.row1 ++
  P256InternalMulProgram.row2 ++ P256InternalMulProgram.row3

theorem prefix_count : code.length = 97 := by rfl

theorem source_refines (state : State) : view (run radix code state) = normalized (view state) := by
  simp only [code, normalized, run_append, row3_exact, row2_exact, row1_exact, row0_exact]

theorem four_row_values (left : Words) (right v0 v1 v2 v3 : Nat)
    (h0 : v0 = left.w0 * right + radix ^ 5 * left.w1 + radix ^ 6 * left.w2 + radix ^ 7 * left.w3)
    (h1 : v1 + radix ^ 5 * left.w1 = v0 + radix * left.w1 * right)
    (h2 : v2 + radix ^ 6 * left.w2 = v1 + radix ^ 2 * left.w2 * right)
    (h3 : v3 + radix ^ 7 * left.w3 = v2 + radix ^ 3 * left.w3 * right) : v3 = pack left * right := by
  unfold pack
  linear_combination h0 + h1 + h2 + h3

theorem normalized_contract (bank : Bank) (leftBound : bounded bank.high) (rightBound : bounded bank.right) :
    Bounded (normalized bank) ∧ value (normalized bank) = pack bank.high * pack bank.right ∧
      (normalized bank).right = bank.right := by
  let b0 := row0 bank
  let b1 := row1 b0
  let b2 := row2 b1
  let b3 := row3 b2
  have first := row0_contract bank leftBound rightBound
  have second := row1_contract b0 first.1
  have third := row2_contract b1 second.1
  have fourth := row3_contract b2 third.1
  have equation1 : value b1 + radix ^ 5 * bank.high.w1 = value b0 + radix * bank.high.w1 * pack bank.right := second.2
  have equation2 : value b2 + radix ^ 6 * bank.high.w2 = value b1 + radix ^ 2 * bank.high.w2 * pack bank.right := third.2
  have equation3 : value b3 + radix ^ 7 * bank.high.w3 = value b2 + radix ^ 3 * bank.high.w3 * pack bank.right := fourth.2
  exact ⟨fourth.1, four_row_values bank.high (pack bank.right) (value b0) (value b1) (value b2) (value b3)
    first.2 equation1 equation2 equation3, rfl⟩

theorem literal_product_contract (state : State) (leftBound : bounded (view state).high) (rightBound : bounded (view state).right) :
    Bounded (view (run radix code state)) ∧
      value (view (run radix code state)) = pack (view state).high * pack (view state).right ∧
      (view (run radix code state)).right = (view state).right := by
  rw [source_refines]
  exact normalized_contract (view state) leftBound rightBound

end Cryptopals.P256InternalMulProduct
