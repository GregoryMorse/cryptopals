import GeneratedRSA61SearchAdmission
import LucasPrimitiveOrder61

set_option autoImplicit false
set_option Elab.async false

/-! Any candidate admitted by the bounded search has exact multiplicative
order for both the existing signature and message residues. This does not
assume that first-match returns the numerical witness used to prove existence. -/
namespace Cryptopals.GeneratedRSA61SelectedOrders

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open ConcreteDuplicateRSA61Inputs (signature message)
open PracticalLucasAdmission61

theorem admitted_orders (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    orderOf (signature : ZMod (candidate base pair)) = candidate base pair - 1 ∧
    orderOf (message : ZMod (candidate base pair)) = candidate base pair - 1 := by
  simp only [admitted, Bool.and_eq_true, decide_eq_true_eq,
    List.all_eq_true] at accepted
  rcases accepted.1 with
    ⟨⟨⟨⟨⟨⟨_, _⟩, certificate⟩, sigFull⟩, msgFull⟩, sigLower⟩, msgLower⟩
  obtain ⟨large, product, factorsPrime, _, _⟩ :=
    (valid_lucas_iff (candidate base pair) lucasWitness
      (factorList base pair)).mp certificate
  have signatureCertificate :
      validLucas (candidate base pair) signature (factorList base pair) = true :=
    (valid_lucas_iff _ _ _).mpr
      ⟨large, product, factorsPrime, sigFull, sigLower⟩
  have messageCertificate :
      validLucas (candidate base pair) message (factorList base pair) = true :=
    (valid_lucas_iff _ _ _).mpr
      ⟨large, product, factorsPrime, msgFull, msgLower⟩
  exact ⟨LucasPrimitiveOrder61.valid_lucas_exact_order
      _ _ _ signatureCertificate,
    LucasPrimitiveOrder61.valid_lucas_exact_order
      _ _ _ messageCertificate⟩

end Cryptopals.GeneratedRSA61SelectedOrders
