import RC4ReferenceCounts
import Mathlib.Tactic.FinCases

/-! The exact integer L1 distance between an empirical byte histogram
    and one of its XOR shifts. -/
namespace Cryptopals.RC4ReferenceL1Core

abbrev Byte := Fin 256

def xorL1 (counts : Byte → Nat) (delta : Byte) : Nat :=
  ∑ value : Byte, ((counts value - counts (value ^^^ delta)) +
    (counts (value ^^^ delta) - counts value))

end Cryptopals.RC4ReferenceL1Core
