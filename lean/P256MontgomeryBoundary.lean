import P256MontgomeryProduct

set_option autoImplicit false

/-! A closed arithmetic counterexample to unconditional canonical output.
The input words are bounded; neither operand is a canonical field input.
The residue theorem still holds. No paper erratum is inferred. -/
namespace Cryptopals.P256MontgomeryBoundary

open P256CarryLimb
open P256MontgomeryFold (prime)

def bound : Nat := radix ^ 4
def gap : Nat := bound - prime
def quotient : Nat := 2 ^ 32 + 1
def remainder : Nat := bound - quotient * gap
def left : Nat := bound - 1
def right : Nat := bound - remainder
def output : Nat := bound - remainder - quotient

theorem boundary_parameters :
    0 < remainder ∧ remainder < bound ∧ left < bound ∧ right < bound ∧
      prime ≤ left ∧ prime ≤ right ∧ prime ≤ output ∧ output < bound := by decide

theorem boundary_reduction : WordMontgomeryReduction.run radix prime 4 (left * right) =
    bound + prime - remainder - quotient := by decide

theorem boundary_selector :
    WordMontgomeryReduction.select bound prime (bound + prime - remainder - quotient) = output := by decide

theorem manual_boundary_value : pack (P256MontgomeryProduct.multiply (unpack left) (unpack right)) = output := by
  have product := (P256MontgomeryProduct.multiply_contract (unpack left) (unpack right)
    (unpack_bounded _) (unpack_bounded _)).2
  rw [pack_unpack left boundary_parameters.2.2.1, pack_unpack right boundary_parameters.2.2.2.1,
    boundary_reduction] at product
  exact product.trans boundary_selector

theorem manual_boundary_noncanonical :
    prime ≤ pack (P256MontgomeryProduct.multiply (unpack left) (unpack right)) := by
  rw [manual_boundary_value]
  exact boundary_parameters.2.2.2.2.2.2.1

end Cryptopals.P256MontgomeryBoundary
