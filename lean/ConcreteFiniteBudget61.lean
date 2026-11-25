import ConcreteFiniteSelection61
import FiniteOneWitnessBudget61
import DuplicateSignatureRSAAllResidues61

set_option autoImplicit false

namespace Cryptopals.ConcreteFiniteBudget61

open ConcreteFiniteSelection61 ConcreteDuplicateRSA61Inputs
open FiniteCandidateSelection61 FiniteOneWitnessBudget61
open Cryptopals.DuplicateSignatureRSAAllResidues61 ModularArithmetic

theorem pair_population : Fintype.card Pair128 = 2 ^ 256 := by
  simp only [Pair128, Fintype.card_prod, Fintype.card_fin]
  rw [← pow_add]

/-- The admission predicate carries the full mathematical key property,
    including zero divisors of the product modulus. -/
theorem admitted_all_residues (candidate : Pair128)
    (admitted : Admitted candidate) :
    ∃ exponent privateExponent : Nat,
      exponent ≠ 3 ∧
      signature ^ exponent % (candidate.1.val * candidate.2.val) = message ∧
      ∀ value : Nat, value < candidate.1.val * candidate.2.val →
        powMod (powMod value exponent
          (candidate.1.val * candidate.2.val)) privateExponent
          (candidate.1.val * candidate.2.val) = value := by
  rcases admitted with ⟨_, _, primeLeft, primeRight, _, coprime,
    large, _, exponent, privateExponent, different, inverse, verifies⟩
  refine ⟨exponent, privateExponent, different, verifies, ?_⟩
  intro value inside
  exact rsa_lcm_all_residues candidate.1.val candidate.2.val
    exponent privateExponent value primeLeft primeRight coprime
    large inverse inside

/-- Fully quantified failure bound for independent uniform draws over the
    full 128-bit pair domain. This uses the certified literal only as an
    existence witness; the enormous source budget is not practical. -/
theorem certified_domain_exhaustion_128 :
    Fintype.card (AllInvalid admittedPairs (128 * Fintype.card Pair128)) *
        2 ^ 128 ≤
      Fintype.card (Fin (128 * Fintype.card Pair128) → Pair128) :=
  one_witness_exhaustion_128 admittedPairs admitted_pairs_nonempty

end Cryptopals.ConcreteFiniteBudget61
