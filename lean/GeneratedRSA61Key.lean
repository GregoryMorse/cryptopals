import GeneratedRSA61Inputs
import DuplicateSignatureRSAAllResidues61

set_option autoImplicit false
set_option Elab.async false

/-! Exact arithmetic of the replacement key obtained from the two
smooth-predecessor search witnesses. The candidate search and local-log
computation are separate obligations. -/
namespace Cryptopals.GeneratedRSA61Key

open GeneratedRSA61Inputs
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

def exponent : Nat :=
  11062250240079040507925592660565567634902281637083416961701900237544823797971

def privateExponent : Nat :=
  11790759459937334459697737182101867852823483901931870139905367242204935098819

theorem modulus_coprime : p.Coprime q := by decide +kernel

theorem period_large : 1 < Nat.lcm (p - 1) (q - 1) := by decide

theorem message_inside : message < p * q := by decide

theorem exponent_differs : exponent ≠ 3 := by decide

theorem inverse_period :
    exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
      1 % Nat.lcm (p - 1) (q - 1) := by decide +kernel

theorem signature_verifies :
    powMod signature exponent (p * q) = message := by decide +kernel

theorem all_residues (value : Nat) (inside : value < p * q) :
    powMod (powMod value exponent (p * q)) privateExponent (p * q) = value :=
  DuplicateSignatureRSAAllResidues61.rsa_lcm_all_residues
    p q exponent privateExponent value p_prime q_prime modulus_coprime
    period_large inverse_period inside

theorem fixed_key_sound :
    exponent ≠ 3 ∧
    powMod signature exponent (p * q) = message ∧
    (∀ value, value < p * q →
      powMod (powMod value exponent (p * q)) privateExponent (p * q) = value) :=
  ⟨exponent_differs, signature_verifies, all_residues⟩

end Cryptopals.GeneratedRSA61Key
