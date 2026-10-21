import Solution5_36

namespace Cryptopals.ZeroKeySRP
open Cryptopals.ModularArithmetic Cryptopals.SRP

theorem multiple_secret_zero (modulus multiplier verifier scrambling bob : Nat)
    (positive : 0 < bob) :
    serverSecret modulus (multiplier * modulus) verifier scrambling bob = 0 := by
  unfold serverSecret
  rw [← reduced_base]
  have zero : multiplier * modulus * powMod verifier scrambling modulus % modulus = 0 := by
    simp [Nat.mul_mod]
  rw [zero]
  exact zero_positive_power _ _ positive

theorem password_free_proof (proof : Nat → Salt → Tag)
    (modulus multiplier verifier scrambling bob : Nat) (salt : Salt) (positive : 0 < bob) :
    proof (serverSecret modulus (multiplier * modulus) verifier scrambling bob) salt = proof 0 salt := by
  rw [multiple_secret_zero _ _ _ _ _ positive]

theorem concrete_password_free_proof (modulus multiplier verifier scrambling bob : Nat)
    (salt : List Cryptopals.FixedXor.Byte) (positive : 0 < bob) :
    proofFor (serverSecret modulus (multiplier * modulus) verifier scrambling bob) salt =
      proofFor 0 salt :=
  password_free_proof proofFor modulus multiplier verifier scrambling bob salt positive

def validPublic (modulus peerValue : Nat) : Prop := 0 < peerValue ∧ peerValue < modulus

theorem hardened_rejects_multiples (modulus multiplier : Nat) :
    ¬ validPublic modulus (multiplier * modulus) := by
  unfold validPublic
  cases multiplier with
  | zero => simp
  | succ k =>
      have := Nat.le_mul_of_pos_left modulus (by omega : 0 < k + 1)
      omega

theorem squared_modulus_is_a_multiple (modulus verifier scrambling bob : Nat) (positive : 0 < bob) :
    serverSecret modulus (modulus^2) verifier scrambling bob = 0 := by
  rw [Nat.pow_two]
  exact multiple_secret_zero _ _ _ _ _ positive

def run : IO Unit := IO.println s!"SRP A=2N: secret {serverSecret 37 74 5 13 11}"
end Cryptopals.ZeroKeySRP
