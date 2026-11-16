import Solution6_43

set_option autoImplicit false

namespace Cryptopals.RepeatedNonceDSA
open Cryptopals.DSAAlgebra

def recoverNonce (hash1 hash2 inverseDifference q : Int) :=
  ((hash1 - hash2) * inverseDifference) % q

theorem subtract_signatures (hash1 hash2 privateKey r s1 s2 nonce q : Int)
    (first : Congruent (s1 * nonce) (hash1 + privateKey * r) q)
    (second : Congruent (s2 * nonce) (hash2 + privateKey * r) q) :
    Congruent ((s1 - s2) * nonce) (hash1 - hash2) q := by
  have result := congruent_sub _ _ _ _ q first second
  simpa [Int.sub_mul, Int.add_sub_add_right] using result

theorem nonce_recovery_congruence (hash1 hash2 s1 s2 nonce inverseDifference q : Int)
    (difference : Congruent ((s1 - s2) * nonce) (hash1 - hash2) q)
    (unit : Congruent ((s1 - s2) * inverseDifference) 1 q) :
    Congruent ((hash1 - hash2) * inverseDifference) nonce q := by
  have multiplied := congruent_mul _ _ inverseDifference inverseDifference q difference.symm rfl
  have canceled := inverse_cancels nonce (s1 - s2) inverseDifference q unit
  have canceled' : Congruent (((s1 - s2) * nonce) * inverseDifference) nonce q := by
    simpa [Int.mul_comm, Int.mul_left_comm, Int.mul_assoc] using canceled
  exact multiplied.trans canceled'

theorem nonce_recovery_exact (hash1 hash2 s1 s2 nonce inverseDifference q : Int)
    (range : 0 ≤ nonce ∧ nonce < q)
    (difference : Congruent ((s1 - s2) * nonce) (hash1 - hash2) q)
    (unit : Congruent ((s1 - s2) * inverseDifference) 1 q) :
    recoverNonce hash1 hash2 inverseDifference q = nonce := by
  have result := nonce_recovery_congruence hash1 hash2 s1 s2 nonce inverseDifference q difference unit
  unfold Congruent at result
  simpa [recoverNonce, Int.emod_eq_of_lt range.1 range.2] using result

theorem equal_signatures_no_inverse (s inverse q : Int) (large : 1 < q) :
    ¬ Congruent ((s - s) * inverse) 1 q := by
  simp [Congruent, Int.emod_eq_of_lt (by omega : 0 ≤ (1 : Int)) (by omega : (1 : Int) < q)]

theorem small_repeated_nonce : recoverNonce 7 12 10 11 = 5 := by decide +kernel

def run : IO Unit := IO.println s!"Repeated-nonce DSA: recovered k = {recoverNonce 7 12 10 11}"
end Cryptopals.RepeatedNonceDSA
