import SEAHeightProgram

set_option autoImplicit false

/-! Syntax is independent of the integer/partial cost proofs, so literal
source schedules can be checked without loading their complete proof graph. -/
namespace Cryptopals.SEAClassicRawSyntax

inductive Operation where
  | constant (value : Int)
  | neg | add | sub | mul | normalize | inverse
  | integerPower (exponent : Nat)
  | modularPower (exponent : Nat)
  | quotientPower (divisor : Nat)
  | partialDerivative (dx dy : Nat)
  deriving DecidableEq

end Cryptopals.SEAClassicRawSyntax
