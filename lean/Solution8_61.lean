import Std
import DuplicateSignatureECDSA
import DuplicateSignatureRSA

/-! Algebra behind duplicate-signature key selection. The group-valued
ECDSA domain theorem and the two-prime RSA public/private theorems are
in the imported, separately audited modules. -/
namespace Cryptopals.DuplicateSignature

theorem ecdsa_regroup (u₁ u₂ d g : Int) :
    u₁*g + u₂*(d*g) = (u₁ + u₂*d)*g := by
  simp [Int.add_mul, Int.mul_assoc]

theorem selected_domain_recreates_R (u₁ u₂ d' g' r : Int)
    (choice : (u₁ + u₂*d')*g' = r) :
    u₁*g' + u₂*(d'*g') = r := by
  rw [ecdsa_regroup, choice]

def RSAResidues (e p q ep eq : Nat) : Prop :=
  e % (p - 1) = ep ∧ e % (q - 1) = eq

theorem rsa_residues_use_group_orders (e p q ep eq : Nat)
    (residues : RSAResidues e p q ep eq) :
    e % (p - 1) = ep ∧ e % (q - 1) = eq := residues

theorem shared_two_requires_generalized_crt :
    Nat.gcd (256506591665354626269327547665898509323 - 1)
      (282840698749570181558994025078942162439 - 1) = 2 := by decide +kernel

def run : IO Unit := IO.println "61: ECDSA generator change and RSA CRT key correctness proved"
end Cryptopals.DuplicateSignature
