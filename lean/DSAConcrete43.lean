import Solution6_43
import Solution4_28
import ModularArithmetic

namespace Cryptopals.SmallNonceDSA

/-- The official challenge 43 public transcript, represented as integers. -/
def p43 : Nat := 0x800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1
def q43 : Nat := 0xf4f47f05794b256174bba6e9b396a7707e563c5b
def g43 : Nat := 0x5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c887892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291
def y43 : Nat := 0x84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bcd7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17
def r43 : Nat := 548099063082341131477253921760299949438196259240
def s43 : Nat := 857042759984254168557880549501802188789837994940
def x43 : Nat := 0x15fb2873d16b3e129ff76d0918fd7ada54659e49
def message43 := Cryptopals.SingleByteXor.ascii "For those that envy a MC it can be hazardous to your health\nSo be friendly, a matter of life and death, just like a etch-a-sketch\n"
def messageDigest43 : Cryptopals.SHA1.State :=
  ⟨#[0xd2d0714f, 0x014a9784, 0x047eaecc, 0xf9565200, 0x45c45265], by rfl⟩
def privateHex43 := Cryptopals.SingleByteXor.ascii "15fb2873d16b3e129ff76d0918fd7ada54659e49"
def fingerprint43 : Cryptopals.SHA1.State :=
  ⟨#[0x0954edd5, 0xe0afe554, 0x2a4adf01, 0x2611a919, 0x12a3ec16], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_message_sha1 : Cryptopals.SHA1.digest message43 = messageDigest43 := by
  decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_fingerprint : Cryptopals.SHA1.digest privateHex43 = fingerprint43 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem nonce_generates_r : Cryptopals.ModularArithmetic.powMod g43 16575 p43 % q43 = r43 := by
  decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem recovered_key_matches_public : Cryptopals.ModularArithmetic.powMod g43 x43 p43 = y43 := by
  decide +kernel

/-- The 160-bit message hash is the five SHA-1 state words in big-endian order. -/
def h43 : Nat := 0xd2d0714f014a9784047eaeccf956520045c45265
theorem hash_integer_from_digest :
    h43 = (((((messageDigest43[0].toNat * 2^32 + messageDigest43[1].toNat)
      * 2^32 + messageDigest43[2].toNat) * 2^32 + messageDigest43[3].toNat)
      * 2^32 + messageDigest43[4].toNat)) := by decide +kernel
def inverseS43 : Nat := 1179174539442648491536764966765806905736788578055

theorem published_signing_equation :
    s43 * 16575 % q43 = (h43 + x43 * r43) % q43 := by decide +kernel
theorem published_s_inverse : s43 * inverseS43 % q43 = 1 := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_signature_verifies :
    (Cryptopals.ModularArithmetic.powMod g43 (h43 * inverseS43 % q43) p43 *
       Cryptopals.ModularArithmetic.powMod y43 (r43 * inverseS43 % q43) p43
       % p43) % q43 = r43 := by decide +kernel

end Cryptopals.SmallNonceDSA
