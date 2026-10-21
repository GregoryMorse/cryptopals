import ModularArithmetic

namespace Cryptopals.DiffieHellman
open Cryptopals.ModularArithmetic

def publicValue (modulus generator exponent : Nat) : Nat := powMod generator exponent modulus
def shared (modulus peer exponent : Nat) : Nat := powMod peer exponent modulus

theorem agreement (modulus generator alice bob : Nat) :
    shared modulus (publicValue modulus generator bob) alice =
      shared modulus (publicValue modulus generator alice) bob := by
  unfold shared publicValue
  rw [nested_power, nested_power, Nat.mul_comm bob alice]

theorem shared_exponent (modulus generator alice bob : Nat) :
    shared modulus (publicValue modulus generator bob) alice =
      powMod generator (alice * bob) modulus := by
  unfold shared publicValue
  rw [nested_power, Nat.mul_comm bob alice]

theorem public_value_bounded (modulus generator exponent : Nat) (positive : 0 < modulus) :
    publicValue modulus generator exponent < modulus := powMod_bound _ _ _ positive

theorem small_vector : shared 37 (publicValue 37 5 29) 17 = 19 := by decide +kernel

def run : IO Unit := IO.println s!"DH small-group secret: {shared 37 (publicValue 37 5 29) 17}"
end Cryptopals.DiffieHellman
