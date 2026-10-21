import ModularArithmetic
import DSAAlgebra

set_option autoImplicit false

namespace Cryptopals.DSAParameterTampering
open Cryptopals.ModularArithmetic
open Cryptopals.DSAAlgebra

def verifierValue (p q g publicKey u1 u2 : Nat) :=
  (powMod g u1 p * powMod publicKey u2 p % p) % q
def ValidGenerator (p g : Nat) : Prop := 1 < g ∧ g < p

theorem zero_generator_r (p q nonce : Nat) (positive : 0 < nonce) :
    powMod 0 nonce p % q = 0 := by rw [zero_positive_power _ _ positive]; simp

theorem zero_generator_verifier (p q publicKey u1 u2 : Nat) (positive : 0 < u1) :
    verifierValue p q 0 publicKey u1 u2 = 0 := by
  simp [verifierValue, zero_positive_power _ _ positive]

theorem one_mod_p (p exponent : Nat) (large : 1 < p) : powMod (p + 1) exponent p = 1 := by
  rw [← reduced_base (p + 1) exponent p]
  have reduced : (p + 1) % p = 1 := by simp [Nat.mod_eq_of_lt large]
  rw [reduced, one_power, Nat.mod_eq_of_lt large]

theorem magic_signature_hash_independent (p q publicKey u1 z : Nat) (large : 1 < p) :
    verifierValue p q (p + 1) publicKey u1 z = powMod publicKey z p % q := by
  unfold verifierValue
  rw [one_mod_p _ _ large, Nat.one_mul]
  simp [powMod_eq]

theorem magic_signature_equation (r z inverseZ q : Int)
    (unit : Congruent (inverseZ * z) 1 q) :
    Congruent ((r * inverseZ) * z) r q := inverse_cancels r inverseZ z q unit

theorem magic_verification_exponent (r s z inverseS q : Int)
    (signed : Congruent (s * z) r q) (unit : Congruent (s * inverseS) 1 q) :
    Congruent (r * inverseS) z q := by
  have multiplied := congruent_mul r (s * z) inverseS inverseS q signed.symm rfl
  have canceled := inverse_cancels z s inverseS q unit
  have canceled' : Congruent ((s * z) * inverseS) z q := by
    simpa [Int.mul_assoc, Int.mul_comm, Int.mul_left_comm] using canceled
  exact multiplied.trans canceled'

theorem zero_rejected (p : Nat) : ¬ ValidGenerator p 0 := by simp [ValidGenerator]
theorem one_rejected (p : Nat) : ¬ ValidGenerator p 1 := by simp [ValidGenerator]
theorem p_plus_one_rejected (p : Nat) : ¬ ValidGenerator p (p + 1) := by
  unfold ValidGenerator
  omega

theorem zero_exponent_exception (p : Nat) (large : 1 < p) : powMod 0 0 p = 1 := by
  simp [powMod_eq, Nat.mod_eq_of_lt large]

theorem small_magic_signature :
    verifierValue 23 11 24 8 3 2 = 7 ∧ verifierValue 23 11 24 8 9 2 = 7 := by
  decide +kernel

def run : IO Unit := IO.println "DSA parameter tampering: g=0 collapses r; g=p+1 removes the hash"
end Cryptopals.DSAParameterTampering
