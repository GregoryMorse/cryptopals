import Solution5_33

namespace Cryptopals.PublicKeyMITM
open Cryptopals.ModularArithmetic

def validPeer (modulus peerValue : Nat) : Prop := 1 < peerValue ∧ peerValue < modulus - 1

theorem injected_modulus_secret (modulus exponent : Nat) (positive : 0 < exponent) :
    Cryptopals.DiffieHellman.shared modulus modulus exponent = 0 :=
  modulus_positive_power _ _ positive

theorem both_participants_zero (modulus alice bob : Nat)
    (alicePositive : 0 < alice) (bobPositive : 0 < bob) :
    powMod modulus alice modulus = 0 ∧ powMod modulus bob modulus = 0 :=
  ⟨modulus_positive_power _ _ alicePositive, modulus_positive_power _ _ bobPositive⟩

/-- Any deterministic integer encoding/hash/truncation agrees on this known secret. -/
theorem attacker_derives_key (derive : Nat → Key) (modulus exponent : Nat)
    (positive : 0 < exponent) :
    derive (powMod modulus exponent modulus) = derive 0 := by
  rw [modulus_positive_power _ _ positive]

theorem validation_rejects_modulus (modulus : Nat) : ¬ validPeer modulus modulus := by
  unfold validPeer
  omega

theorem positive_exponent_is_necessary : powMod 37 0 37 = 1 := by decide +kernel

def run : IO Unit := IO.println s!"Injected p: shared secret {powMod 37 17 37}"
end Cryptopals.PublicKeyMITM
