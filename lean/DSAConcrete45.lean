import Solution6_45
import DSAConcrete43

namespace Cryptopals.DSAParameterTampering
open Cryptopals.SmallNonceDSA
open Cryptopals.ModularArithmetic

def hello := Cryptopals.SingleByteXor.ascii "Hello, world"
def goodbye := Cryptopals.SingleByteXor.ascii "Goodbye, world"
def helloDigest : Cryptopals.SHA1.State :=
  ⟨#[0xe02aa1b1, 0x06d5c7c6, 0xa98def2b, 0x13005d5b, 0x84fd8dc8], by rfl⟩
def goodbyeDigest : Cryptopals.SHA1.State :=
  ⟨#[0xdc519a45, 0x10e5e848, 0xe1f77da4, 0x09fa1410, 0xc84d43fb], by rfl⟩
def helloHash : Nat := 0xe02aa1b106d5c7c6a98def2b13005d5b84fd8dc8
def goodbyeHash : Nat := 0xdc519a4510e5e848e1f77da409fa1410c84d43fb
def private45 : Nat := 0x499e6554da7afd18096df79f123e6bd17328fb15
def public45 : Nat := 0x57942333800736208b2507b55fff34cdea642b35b9ddbb02f309495d235fb4c268d7fb609bcaf79a355d6b87eea04609022a0559e1406c7c71e1c2b291dcb8bc45b9400a46b8c56bd6daadd0d668784a2a62f32e17f908f5fb59e920a040a7590fb2370e5d0026d81ca94f0e40ac6e332b3b20722591ab78cc51b6e32ce738e2
def zeroS : Nat := 782157604911029776181625481635718013038797336095
def zeroInverseS : Nat := 419690811605072925533456363699724103201793051683
def magicR : Nat := 413304829806384098805889196708418360691592761863
def magicS : Nat := 139365463449138026988162046683240057753868283242
def magicInverseS : Nat := 933912323828353904630944434339643165083089292484

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem hello_sha1 : Cryptopals.SHA1.digest hello = helloDigest := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem goodbye_sha1 : Cryptopals.SHA1.digest goodbye = goodbyeDigest := by decide +kernel
theorem hello_hash_integer :
    helloHash = (((((helloDigest[0].toNat * 2^32 + helloDigest[1].toNat)
      * 2^32 + helloDigest[2].toNat) * 2^32 + helloDigest[3].toNat)
      * 2^32 + helloDigest[4].toNat)) := by decide +kernel
theorem goodbye_hash_integer :
    goodbyeHash = (((((goodbyeDigest[0].toNat * 2^32 + goodbyeDigest[1].toNat)
      * 2^32 + goodbyeDigest[2].toNat) * 2^32 + goodbyeDigest[3].toNat)
      * 2^32 + goodbyeDigest[4].toNat)) := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem public_from_private : powMod g43 private45 p43 = public45 := by decide +kernel
theorem zero_signature_from_nonce :
    powMod 0 7 p43 % q43 = 0 ∧
    799112111447091572594409948670687080062111383019 * 7 % q43 = 1 ∧
    helloHash * 799112111447091572594409948670687080062111383019 % q43 = zeroS := by
  decide +kernel
theorem zero_signature_inverse : zeroS * zeroInverseS % q43 = 1 := by decide +kernel
theorem zero_hello_exponent : helloHash * zeroInverseS % q43 = 7 := by decide +kernel
theorem zero_goodbye_exponent :
    goodbyeHash * zeroInverseS % q43 = 326447200635048630000050205286137113286835813966 := by
  decide +kernel
theorem zero_hello_accepted :
    verifierValue p43 q43 0 public45 (helloHash * zeroInverseS % q43) 0 = 0 := by
  exact zero_generator_verifier _ _ _ _ _ (by decide +kernel)
theorem zero_goodbye_accepted :
    verifierValue p43 q43 0 public45 (goodbyeHash * zeroInverseS % q43) 0 = 0 := by
  exact zero_generator_verifier _ _ _ _ _ (by decide +kernel)
theorem zero_not_universal : verifierValue p43 q43 0 public45 0 0 = 1 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem magic_r_from_public : powMod public45 13 p43 % q43 = magicR := by decide +kernel
theorem magic_s_from_z :
    13 * 1183300626565885597880183962454671253168895701778 % q43 = 1 ∧
    magicR * 1183300626565885597880183962454671253168895701778 % q43 = magicS := by
  decide +kernel
theorem magic_s_inverse : magicS * magicInverseS % q43 = 1 := by decide +kernel
theorem magic_verifier_exponent : magicR * magicInverseS % q43 = 13 := by decide +kernel
theorem magic_any_hash (u1 : Nat) :
    verifierValue p43 q43 (p43 + 1) public45 u1 13 = magicR := by
  rw [magic_signature_hash_independent _ _ _ _ _ (by decide +kernel)]
  exact magic_r_from_public
theorem magic_hello_accepted :
    verifierValue p43 q43 (p43 + 1) public45
      (helloHash * magicInverseS % q43) (magicR * magicInverseS % q43) = magicR := by
  rw [magic_verifier_exponent]
  exact magic_any_hash _
theorem magic_goodbye_accepted :
    verifierValue p43 q43 (p43 + 1) public45
      (goodbyeHash * magicInverseS % q43) (magicR * magicInverseS % q43) = magicR := by
  rw [magic_verifier_exponent]
  exact magic_any_hash _

end Cryptopals.DSAParameterTampering
