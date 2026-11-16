import Solution2_11
import Solution2_13
import Solution2_16
import EcbOracleDiscovery

set_option autoImplicit false

/-! Whole bad events for Set 2's manual mathematical routes. Oracle
contracts are explicit, with no random-collision or successful-scan premise. -/
namespace Cryptopals.Set2ChallengeLedger

open FixedXor
abbrev Block := AES128.State

def Bad9 (size : Nat) (data : List Byte) : Prop :=
  PKCS7.pad size data ≠ some (PKCS7.padded size data) ∨ (PKCS7.padded size data).length % size ≠ 0

theorem no_bad_9 (size : Nat) (data : List Byte) (valid : PKCS7.validSize size) : ¬Bad9 size data := by
  rintro (wrong | unaligned)
  · exact wrong (by simp only [PKCS7.pad, valid, ↓reduceIte])
  · exact unaligned (PKCS7.padded_aligned size data valid.1)

def Bad10 (key iv : Block) (plaintext : List Block) : Prop :=
  CBC.decrypt key iv (CBC.encrypt key iv plaintext) ≠ plaintext

theorem no_bad_10 (key iv : Block) (plaintext : List Block) : ¬Bad10 key iv plaintext := by
  intro failed
  exact failed (CBC.decrypt_encrypt key iv plaintext)

def Bad11 (key : Block) (prefixLength : Nat) (prefixBytes suffixBytes : Nat → Byte)
    (previous c1 c2 c3 c7 : Block) : Prop :=
  ¬ModeDetection.detectedECB
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 1))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 2))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 3))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 4))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 5))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 6))
    (AES128.encrypt key (ModeDetection.oracleBlock prefixLength prefixBytes suffixBytes 7)) ∨
  ModeDetection.detectedECB c1 c2 c3 previous
    (AES128.encrypt key (CBC.xorBlock ModeDetection.bBlock previous))
    (AES128.encrypt key (CBC.xorBlock ModeDetection.bBlock
      (AES128.encrypt key (CBC.xorBlock ModeDetection.bBlock previous)))) c7

theorem no_bad_11 (key : Block) (prefixLength : Nat) (prefixBytes suffixBytes : Nat → Byte)
    (previous c1 c2 c3 c7 : Block) (low : 5 ≤ prefixLength) (high : prefixLength ≤ 10) :
    ¬Bad11 key prefixLength prefixBytes suffixBytes previous c1 c2 c3 c7 := by
  rintro (missed | falsePositive)
  · exact missed (ModeDetection.oracle_ecb_detector_correct key prefixLength prefixBytes suffixBytes low high)
  · exact ModeDetection.cbc_detector_no_false_positive key ModeDetection.bBlock previous c1 c2 c3 c7 falsePositive

def Bad12 (key : Block) (secret : List Byte) : Prop :=
  EcbOracleDiscovery.recoverSuffix (fun count => SuffixAttack.paddedLength (secret.length + count))
    (AES128.encrypt key) (SuffixAttack.targetOracle key SuffixAttack.contextFromPrefix secret) ≠ some secret

theorem no_bad_12 (key : Block) (secret : List Byte) : ¬Bad12 key secret := by
  intro failed
  exact failed (EcbOracleDiscovery.complete_observed_suffix key secret)

def Bad13 (key : Block) : Prop :=
  PaddingValidation.unpad 16
    ((ECB.decrypt key (ProfileAttack.forgeAdmin (ProfileAttack.encryptProfile key))).flatMap Vector.toList) ≠
      some ProfileAttack.adminProfile

theorem no_bad_13 (key : Block) : ¬Bad13 key := by
  intro failed
  exact failed (ProfileAttack.forge_admin_for_every_key key)

def Bad14 (key : Block) (prefixLength : Nat) (prefixBlocks : List Block) (secret : List Byte)
    (first second : Byte) (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte) : Prop :=
  EcbOracleDiscovery.recoverPrefixed (EcbOracleDiscovery.modelQuery key prefixLength prefixBytes suffixBytes)
    (EcbOracleDiscovery.modelBlockCount prefixLength secret.length) first second
    (fun metadata n => SuffixAttack.paddedLength (prefixBlocks.length * 16 + secret.length + n) - metadata.2.2 * 16)
    (fun _ block => ECB.encrypt key (prefixBlocks ++ [block]))
    (fun _ => SuffixAttack.targetOracle key SuffixAttack.contextFromPrefix secret) ≠
      some ((prefixLength, PrefixAttack.alignmentPadding prefixLength,
        (prefixLength + PrefixAttack.alignmentPadding prefixLength) / 16), secret)

theorem no_bad_14 (key : Block) (prefixLength : Nat) (prefixBlocks : List Block) (secret : List Byte)
    (first second : Byte) (different : first ≠ second)
    (prefixBytes : Nat → Byte) (suffixBytes : Nat → Nat → Byte)
    (count : prefixBlocks.length = (prefixLength + PrefixAttack.alignmentPadding prefixLength) / 16) :
    ¬Bad14 key prefixLength prefixBlocks secret first second prefixBytes suffixBytes := by
  intro failed
  exact failed (EcbOracleDiscovery.complete_observed_prefixed key prefixLength prefixBlocks secret first second
    different prefixBytes suffixBytes count)

def ValidPadding (size : Nat) (data result : List Byte) : Prop :=
  ∃ count : Nat, 0 < count ∧ count ≤ size ∧ data.length % size = 0 ∧
    data = result ++ List.replicate count (BitVec.ofNat 8 count)

theorem strict_padding_iff (size : Nat) (data result : List Byte) (valid : PKCS7.validSize size) :
    PaddingValidation.unpad size data = some result ↔ ValidPadding size data result := by
  constructor
  · exact PaddingValidation.accepted_suffix size data result
  · rintro ⟨count, positive, within, aligned, equal⟩
    have fits : count < 256 := Nat.lt_of_le_of_lt within valid.2
    have byte : (BitVec.ofNat 8 count).toNat = count := by
      simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt fits]
    subst data
    have last : (result ++ List.replicate count (BitVec.ofNat 8 count)).getLast? =
        some (BitVec.ofNat 8 count) := by simp [List.getLast?_replicate, Nat.ne_of_gt positive]
    simp only [PaddingValidation.unpad, valid, aligned, and_self, ↓reduceIte, last, byte]
    simp [positive, within]

def Bad15 (size : Nat) (data result : List Byte) : Prop :=
  ¬(PaddingValidation.unpad size data = some result ↔ ValidPadding size data result)

theorem no_bad_15 (size : Nat) (data result : List Byte) (valid : PKCS7.validSize size) :
    ¬Bad15 size data result := by
  intro failed
  exact failed (strict_padding_iff size data result valid)

def Bad16 (key previous known desired : Block) : Prop :=
  BitflipAttack.decryptBlock key (CBC.xorBlock previous (CBC.xorBlock known desired))
    (AES128.encrypt key (CBC.xorBlock known previous)) ≠ desired

theorem no_bad_16 (key previous known desired : Block) : ¬Bad16 key previous known desired := by
  intro failed
  exact failed (BitflipAttack.chosen_plaintext_forgery key previous known desired)

end Cryptopals.Set2ChallengeLedger
