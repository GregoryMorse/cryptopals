import ConcreteDuplicateRSA61
import Mathlib.Data.Fintype.Basic

set_option autoImplicit false

namespace Cryptopals.ConcreteFiniteSelection61

open ConcreteDuplicateRSA61Inputs ConcreteDuplicateRSA61

/-- The full finite domain of ordered 128-bit factor pairs. The admitted
    predicate below additionally requires both factors to be 128-bit primes. -/
abbrev Pair128 := Fin (2 ^ 128) × Fin (2 ^ 128)

def Admitted (pair : Pair128) : Prop :=
  let left := pair.1.val
  let right := pair.2.val
  2 ^ 127 ≤ left ∧ 2 ^ 127 ≤ right ∧
  left.Prime ∧ right.Prime ∧ left ≠ right ∧ left.Coprime right ∧
  1 < Nat.lcm (left - 1) (right - 1) ∧
  message < left * right ∧
  ∃ exponent privateExponent : Nat,
    exponent ≠ 3 ∧
    exponent * privateExponent % Nat.lcm (left - 1) (right - 1) =
      1 % Nat.lcm (left - 1) (right - 1) ∧
    signature ^ exponent % (left * right) = message

/-- The literal certificate supplies a witness in the full 128-bit domain.
    The domain itself contains every ordered 128-bit pair; it does not embed
    the witness as a search candidate. -/
def certifiedPair : Pair128 :=
  (⟨p, by decide⟩, ⟨q, by decide⟩)

theorem certified_pair_admitted : Admitted certifiedPair := by
  change 2 ^ 127 ≤ p ∧ 2 ^ 127 ≤ q ∧
    p.Prime ∧ q.Prime ∧ p ≠ q ∧ p.Coprime q ∧
    1 < Nat.lcm (p - 1) (q - 1) ∧
    message < p * q ∧
    ∃ exponent privateExponent : Nat,
      exponent ≠ 3 ∧
      exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
        1 % Nat.lcm (p - 1) (q - 1) ∧
      signature ^ exponent % (p * q) = message
  refine ⟨by decide, by decide, p_prime, q_prime, by decide,
    p_q_coprime, by decide, message_below_modulus,
    exponent, privateExponent, public_key_is_different,
    private_inverse_mod_lcm, copied_signature_verifies⟩

noncomputable def admittedPairs : Finset Pair128 := by
  classical
  exact Finset.univ.filter Admitted

private theorem full_pool_nonempty {A : Type} [Fintype A] [DecidableEq A]
    (predicate : A → Prop) [DecidablePred predicate]
    (witness : A) (valid : predicate witness) :
    (Finset.univ.filter predicate).Nonempty := by
  classical
  exact ⟨witness, Finset.mem_filter.mpr ⟨Finset.mem_univ _, valid⟩⟩

theorem admitted_pairs_nonempty : admittedPairs.Nonempty := by
  classical
  exact full_pool_nonempty Admitted certifiedPair certified_pair_admitted

end Cryptopals.ConcreteFiniteSelection61
