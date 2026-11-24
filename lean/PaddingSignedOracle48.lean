import PaddingMalleabilityMath48
import PaddingSelectedCanonical48
import Mathlib.Data.Bool.Basic

set_option autoImplicit false

namespace Cryptopals.PaddingSignedOracle48
open Cryptopals.PaddingMalleabilityMath48
open Cryptopals.ModularArithmetic
open Cryptopals.PaddingSelectedCanonical48

/-- The controller's signed multiplier denotes the same canonical residue
    as reducing that multiplier before an unsigned modular product. -/
theorem signed_multiplier_residue (message modulus : Nat) (multiplier : Int)
    (positiveModulus : 0 < modulus) :
    (((message : Int) * multiplier) % (modulus : Int)).toNat =
      message * (multiplier % (modulus : Int)).toNat % modulus := by
  have modulusNeZero : (modulus : Int) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positiveModulus)
  have residueNonnegative : 0 ≤ multiplier % (modulus : Int) :=
    Int.emod_nonneg _ modulusNeZero
  have residueCast : (((multiplier % (modulus : Int)).toNat : Nat) : Int) =
      multiplier % (modulus : Int) := Int.toNat_of_nonneg residueNonnegative
  have castProduct :
      (((message * (multiplier % (modulus : Int)).toNat % modulus : Nat) : Int)) =
        ((message : Int) * multiplier) % (modulus : Int) := by
    rw [Int.natCast_mod, Int.natCast_mul, residueCast]
    simp only [Int.mul_emod, Int.emod_emod]
  have nonnegative : 0 ≤ ((message : Int) * multiplier) % (modulus : Int) :=
    Int.emod_nonneg _ modulusNeZero
  rw [← Int.toNat_of_nonneg nonnegative]
  exact congrArg Int.toNat castProduct.symm

/-- The encrypted query uses only a ciphertext, public exponent, multiplier,
    modulus and decryption exponent. -/
def decryptedQuery (ciphertext exponent inverseExponent modulus : Nat)
    (multiplier : Int) : Nat :=
  powMod (multipliedCiphertext ciphertext
    (multiplier % (modulus : Int)).toNat exponent modulus)
    inverseExponent modulus

noncomputable def encryptedOracle (ciphertext exponent inverseExponent modulus bound : Nat)
    (multiplier : Int) : Bool := by
  classical
  exact decide (2 * bound ≤
      decryptedQuery ciphertext exponent inverseExponent modulus multiplier ∧
    decryptedQuery ciphertext exponent inverseExponent modulus multiplier < 3 * bound)

theorem decrypted_query_eq_signed_product
    (p q exponent inverseExponent repetitions message : Nat)
    (multiplier : Int)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    (decryptedQuery (powMod message exponent (p * q)) exponent inverseExponent
      (p * q) multiplier : Int) =
      ((message : Int) * multiplier) % ((p * q : Nat) : Int) := by
  have positiveModulus : 0 < p * q := Nat.mul_pos primeP.pos primeQ.pos
  have query := multiplied_ciphertext_decrypts p q exponent inverseExponent
    repetitions message (multiplier % ((p * q : Nat) : Int)).toNat
    primeP primeQ distinct inverseRelation
  have residue := signed_multiplier_residue message (p * q) multiplier positiveModulus
  have modulusNeZero : ((p * q : Nat) : Int) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt positiveModulus)
  have nonnegative : 0 ≤ ((message : Int) * multiplier) % ((p * q : Nat) : Int) :=
    Int.emod_nonneg _ modulusNeZero
  unfold decryptedQuery
  rw [query]
  rw [← residue]
  exact Int.toNat_of_nonneg nonnegative

theorem encrypted_prefix_iff
    (p q exponent inverseExponent repetitions bound : Nat)
    (target : Fin (p * q)) (multiplier : Int)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    (2 * bound ≤
        decryptedQuery (powMod target.val exponent (p * q)) exponent
          inverseExponent (p * q) multiplier ∧
      decryptedQuery (powMod target.val exponent (p * q)) exponent
          inverseExponent (p * q) multiplier < 3 * bound) ↔
      PaddingIntervals.PrefixAccepted ((target.val : Int) * multiplier)
        ((p * q : Nat) : Int) (bound : Int) := by
  have equality := decrypted_query_eq_signed_product p q exponent inverseExponent
    repetitions target.val multiplier primeP primeQ distinct inverseRelation
  constructor
  · intro observed
    change 2 * (bound : Int) ≤ ((target.val : Int) * multiplier) %
        ((p * q : Nat) : Int) ∧
      ((target.val : Int) * multiplier) % ((p * q : Nat) : Int) <
        3 * (bound : Int)
    rw [← equality]
    constructor
    · exact_mod_cast observed.1
    · exact_mod_cast observed.2
  · intro accepted
    change 2 * (bound : Int) ≤ ((target.val : Int) * multiplier) %
        ((p * q : Nat) : Int) ∧
      ((target.val : Int) * multiplier) % ((p * q : Nat) : Int) <
        3 * (bound : Int) at accepted
    rw [← equality] at accepted
    constructor
    · exact_mod_cast accepted.1
    · exact_mod_cast accepted.2

theorem encrypted_oracle_eq_ideal
    (p q exponent inverseExponent repetitions bound : Nat)
    (target : Fin (p * q)) (multiplier : Int)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    encryptedOracle (powMod target.val exponent (p * q)) exponent
        inverseExponent (p * q) bound multiplier =
      idealOracle bound (p * q) target multiplier := by
  classical
  have relation := encrypted_prefix_iff p q exponent inverseExponent
    repetitions bound target multiplier primeP primeQ distinct inverseRelation
  change decide (2 * bound ≤
      decryptedQuery (powMod target.val exponent (p * q)) exponent
        inverseExponent (p * q) multiplier ∧
    decryptedQuery (powMod target.val exponent (p * q)) exponent
      inverseExponent (p * q) multiplier < 3 * bound) =
    decide (PaddingIntervals.PrefixAccepted ((target.val : Int) * multiplier)
      ((p * q : Nat) : Int) (bound : Int))
  exact Bool.decide_congr relation

end Cryptopals.PaddingSignedOracle48
