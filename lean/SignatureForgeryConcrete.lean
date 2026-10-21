import Solution6_42
import Solution4_28
import Solution5_36

namespace Cryptopals.SignatureForgery

/-- Concrete SHA-1 input for the official "hi mom" exercise. -/
def hiMom := Cryptopals.SingleByteXor.ascii "hi mom"
def hiMomDigest : Cryptopals.SHA1.State := ⟨#[0x925a89b4, 0x3f3caff5, 0x07db0a86, 0xd20a2428, 0x007f10b6], by rfl⟩
set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem hi_mom_sha1 : Cryptopals.SHA1.digest hiMom = hiMomDigest := by decide +kernel

/-- 00 01 ff 00 || SHA-1 DigestInfo || SHA1("hi mom") is 39 bytes.
    A 1024-bit block therefore has 89 unchecked trailing bytes. -/
def header : Nat := 254132539039591938078228645638822682326837979963762899008155094992294370517303455836475574
def scale : Nat := 256^89
def modulus : Nat := 157187621179405773874631143136777351352691290889914506833082294245706497729923396482157347871558052800888044967064303672650471959974320007549474643824139900833845983223070678075924924119857951985829209623883537489843180263024175262951497655012622411655288968541300495570489489867528230934057409292175016099351
def candidate : Nat := 176254032823638680266052181223788664320230072357935654621120506023806028294324597941628316711080255506
def strictBlock : Nat := 5486124068793688683255936251187209270074392635932332070112001988456197381759672947165175699536362793613284725337872111744958183862744647903224103718245670299614498700710006264535590197791934024641512541262359795191593456970905950167587431434979106624455857027331030457520777612629140394107535669615071414

/-- Explicit big-endian SHA-1 words and the SHA-1 DigestInfo ASN.1 envelope. -/
def wordBytes (word : BitVec 32) : List Cryptopals.FixedXor.Byte :=
  [BitVec.ofNat 8 (word.toNat / 256^3), BitVec.ofNat 8 (word.toNat / 256^2),
   BitVec.ofNat 8 (word.toNat / 256), BitVec.ofNat 8 word.toNat]
def digestBytes (digest : Cryptopals.SHA1.State) : List Cryptopals.FixedXor.Byte :=
  digest.toList.flatMap wordBytes
def digestInfo : List Cryptopals.FixedXor.Byte :=
  [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02,
   0x1a, 0x05, 0x00, 0x04, 0x14]
def headerBytes : List Cryptopals.FixedXor.Byte :=
  [0, 1, 255, 0] ++ digestInfo ++ digestBytes (Cryptopals.SHA1.digest hiMom)
def strictBytes : List Cryptopals.FixedXor.Byte :=
  [0, 1] ++ List.replicate 90 255 ++ [0] ++ digestInfo ++
    digestBytes (Cryptopals.SHA1.digest hiMom)

theorem header_length : headerBytes.length = 39 := by
  unfold headerBytes
  rw [hi_mom_sha1]
  decide +kernel
theorem strict_length : strictBytes.length = 128 := by
  unfold strictBytes
  rw [hi_mom_sha1]
  decide +kernel
theorem header_from_sha1 : Cryptopals.SRP.decodeInteger headerBytes = header := by
  rw [headerBytes, hi_mom_sha1]
  decide +kernel
theorem strict_from_sha1 : Cryptopals.SRP.decodeInteger strictBytes = strictBlock := by
  rw [strictBytes, hi_mom_sha1]
  decide +kernel

theorem candidate_geometry :
    (candidate - 1)^3 < header * scale ∧
    header * scale ≤ candidate^3 ∧
    candidate^3 < (header + 1) * scale ∧
    candidate^3 < modulus ∧ candidate < modulus := by decide +kernel

theorem concrete_prefix_accepted :
    PrefixWindow header scale (candidate^3 % modulus) := by
  have geometry := candidate_geometry
  rw [Nat.mod_eq_of_lt geometry.2.2.2.1]
  exact ⟨geometry.2.1, geometry.2.2.1⟩

theorem concrete_strict_rejected : candidate^3 % modulus ≠ strictBlock := by
  have geometry := candidate_geometry
  rw [Nat.mod_eq_of_lt geometry.2.2.2.1]
  decide +kernel

end Cryptopals.SignatureForgery
