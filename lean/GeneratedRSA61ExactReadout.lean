import GeneratedRSA61SelectedReadout

set_option autoImplicit false
set_option Elab.async false

/-! The fixed message fits every generated 128-bit prime-product
modulus, so the selected modular readout is the exact message. -/
namespace Cryptopals.GeneratedRSA61ExactReadout

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61PrimeSeparation
open GeneratedRSA61SelectedReadout
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

theorem selected_message_inside (pairP pairQ : Nat × Nat)
    (foundP : firstP = some pairP) (foundQ : firstQ = some pairQ) :
    message < candidate baseP pairP * candidate baseQ pairQ := by
  have pLower := admitted_width baseP pairP 5 (firstP_sound pairP foundP)
  have qLower := admitted_width baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have productLower := Nat.mul_le_mul pLower qLower
  have messageSmall : message < 2 ^ 127 * 2 ^ 127 := by decide
  exact lt_of_lt_of_le messageSmall productLower

theorem selected_signature_exact :
    ∃ (pairP pairQ : Nat × Nat) (exponent : Nat),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      powMod signature exponent
        (candidate baseP pairP * candidate baseQ pairQ) = message ∧
      exponent.Coprime ((candidate baseP pairP - 1).lcm
        (candidate baseQ pairQ - 1)) ∧ exponent ≠ 3 ∧
      exponent < (candidate baseP pairP - 1).lcm
        (candidate baseQ pairQ - 1) := by
  obtain ⟨pairP, pairQ, exponent, foundP, foundQ, readout, coprime, notThree, canonical⟩ :=
    selected_signature_mod_product
  refine ⟨pairP, pairQ, exponent, foundP, foundQ, ?_, coprime, notThree, canonical⟩
  simpa only [Nat.mod_eq_of_lt (selected_message_inside pairP pairQ foundP foundQ)]
    using readout

end Cryptopals.GeneratedRSA61ExactReadout
