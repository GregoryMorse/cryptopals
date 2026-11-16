import Solution6_44
import DSAConcrete43

namespace Cryptopals.RepeatedNonceDSA
open Cryptopals.SmallNonceDSA
open Cryptopals.ModularArithmetic

/-- The first colliding record is index 0, the second is index 8.
    Both strings retain the trailing space in the official dataset. -/
def message1 := Cryptopals.SingleByteXor.ascii "Listen for me, you better listen for me now. "
def message2 := Cryptopals.SingleByteXor.ascii "Pure black people mon is all I mon know. "
def digest1 : Cryptopals.SHA1.State :=
  ⟨#[0xa4db3de2, 0x7e2db3e5, 0xef085ced, 0x2bced91b, 0x82e0df19], by rfl⟩
def digest2 : Cryptopals.SHA1.State :=
  ⟨#[0xd22804c4, 0x899b522b, 0x23eda34d, 0x2137cd8c, 0xc22b9ce8], by rfl⟩
def h1 : Nat := 0xa4db3de27e2db3e5ef085ced2bced91b82e0df19
def h2 : Nat := 0xd22804c4899b522b23eda34d2137cd8cc22b9ce8
def r44 : Nat := 1105520928110492191417703162650245113664610474875
def s1 : Nat := 1267396447369736888040262262183731677867615804316
def s2 : Nat := 1021643638653719618255840562522049391608552714967
def nonce44 : Nat := 108994997653034620063305500641348549625
def inverseDifference : Int := 1284219234257617066136909320248112868134122138774
def private44 : Nat := 0xf1b733db159c66bce071d21e044a48b0e4c1665a
def public44 : Nat := 0x2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821
def privateHex44 := Cryptopals.SingleByteXor.ascii "f1b733db159c66bce071d21e044a48b0e4c1665a"
def fingerprint44 : Cryptopals.SHA1.State :=
  ⟨#[0xca8f6f7c, 0x66fa362d, 0x40760d13, 0x5b763eb8, 0x527d3d52], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem first_message_sha1 : Cryptopals.SHA1.digest message1 = digest1 := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem second_message_sha1 : Cryptopals.SHA1.digest message2 = digest2 := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem private_fingerprint : Cryptopals.SHA1.digest privateHex44 = fingerprint44 := by decide +kernel

theorem first_hash_integer :
    h1 = (((((digest1[0].toNat * 2^32 + digest1[1].toNat)
      * 2^32 + digest1[2].toNat) * 2^32 + digest1[3].toNat)
      * 2^32 + digest1[4].toNat)) := by decide +kernel
theorem second_hash_integer :
    h2 = (((((digest2[0].toNat * 2^32 + digest2[1].toNat)
      * 2^32 + digest2[2].toNat) * 2^32 + digest2[3].toNat)
      * 2^32 + digest2[4].toNat)) := by decide +kernel
theorem published_r_inverse :
    (r44 : Int) * 0xc00af22d5e97bf1c12d260c261793babf60d574d % q43 = 1 := by
  decide +kernel
theorem first_signing_equation : s1 * nonce44 % q43 = (h1 + private44 * r44) % q43 := by decide +kernel
theorem second_signing_equation : s2 * nonce44 % q43 = (h2 + private44 * r44) % q43 := by decide +kernel
theorem difference_inverse :
    (((s1 : Int) - s2) * inverseDifference) % q43 = 1 := by decide +kernel
theorem published_nonce_recovery :
    recoverNonce h1 h2 inverseDifference q43 = nonce44 := by decide +kernel
theorem published_private_recovery :
    recoverPrivate h1 s1 nonce44
      0xc00af22d5e97bf1c12d260c261793babf60d574d q43 = private44 := by
  decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem nonce_generates_shared_r : powMod g43 nonce44 p43 % q43 = r44 := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem recovered_key_matches_public : powMod g43 private44 p43 = public44 := by decide +kernel

def inverseS1 : Nat := 757517700100007936334855059284076178198191340510
def inverseS2 : Nat := 986240699641967951636169634951099053413883119466
theorem first_s_inverse : s1 * inverseS1 % q43 = 1 := by decide +kernel
theorem second_s_inverse : s2 * inverseS2 % q43 = 1 := by decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem first_signature_verifies :
    (powMod g43 (h1 * inverseS1 % q43) p43 *
       powMod public44 (r44 * inverseS1 % q43) p43 % p43) % q43 = r44 := by
  decide +kernel
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem second_signature_verifies :
    (powMod g43 (h2 * inverseS2 % q43) p43 *
       powMod public44 (r44 * inverseS2 % q43) p43 % p43) % q43 = r44 := by
  decide +kernel

end Cryptopals.RepeatedNonceDSA
