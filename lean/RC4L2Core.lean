import RC4ReferenceCounts
import Mathlib.Tactic.FinCases

/-! Exact squared XOR distance of the pinned empirical RC4 byte rows. -/
namespace Cryptopals.RC4L2Core

abbrev Byte := Fin 256

def xorL2 (row : Byte → Nat) (shift : Byte) : Nat :=
  ∑ value : Byte,
    ((row value - row (value ^^^ shift)) +
      (row (value ^^^ shift) - row value))^2

end Cryptopals.RC4L2Core
