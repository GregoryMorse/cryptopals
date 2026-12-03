import GCM63AesUniformCostJoin63
import GCM65AESPacketWork65

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Whole-run fixed-source account for the five manual captures, one
receiver check, and the result's authentication-key check. The checked
four-stage attack charge remains the dominant term. -/
namespace Cryptopals.GCM63WholeRunWork63

open GCM63CaptureModel63 GCM63AesCounterModel63
open GCM63FourStageUniformCost63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word
abbrev State := AES128.State

/- Source call tree for the attack's five captures, one independent H
check in `solve`, and one receiver authentication. A full-size capture
has three CTR blocks; the chosen one-block captures each have one. -/
inductive SourceCall where
  | encrypt (blocks : Nat)
  | authenticate (blocks : Nat)
  | authenticationKey

def sourceCalls : List SourceCall :=
  [.encrypt 3, .encrypt 3, .encrypt 3,
    .encrypt 1, .encrypt 1, .authenticationKey, .authenticate 3]

def aesBlocks : SourceCall -> Nat
  | .encrypt blocks => blocks + 2
  | .authenticate blocks => 2 * blocks + 2
  | .authenticationKey => 1

def ghashBlocks : SourceCall -> Nat
  | .encrypt blocks => blocks + 2
  | .authenticate blocks => blocks + 2
  | .authenticationKey => 0

def ctrBlocks : SourceCall -> Nat
  | .encrypt blocks => blocks
  | .authenticate blocks => 2 * blocks
  | .authenticationKey => 0

def aesOutputConversions : SourceCall -> Nat
  | .encrypt _ => 2
  | .authenticate _ => 2
  | .authenticationKey => 1

def packetCalls : SourceCall -> Nat
  | .encrypt _ => 1
  | .authenticate _ => 1
  | .authenticationKey => 0

theorem source_call_counts :
    (sourceCalls.map aesBlocks).sum = 30 /\
    (sourceCalls.map ghashBlocks).sum = 26 /\
    (sourceCalls.map ctrBlocks).sum = 17 /\
    (sourceCalls.map aesOutputConversions).sum = 13 /\
    (sourceCalls.map packetCalls).sum = 6 := by
  decide

/- The manual AES block price includes per-block key expansion. Each GHASH
block costs one 128-bit state XOR and the checked field multiply. The
51 conversions are 13 AES outputs, 26 GHASH inputs, 6 tags and 6 length
blocks. The final million bit positions cover fixed byte copies, guards,
array allocation, and loop controls on this bounded call tree. -/
def captureReceiverBitUnits : Nat :=
  (sourceCalls.map aesBlocks).sum *
      GCM65AESPacketWork65.manualAesBlockBitUnits +
  (sourceCalls.map ghashBlocks).sum * (98560 + 128) +
  (sourceCalls.map ctrBlocks).sum * 384 +
  ((sourceCalls.map aesOutputConversions).sum +
      (sourceCalls.map ghashBlocks).sum +
      2 * (sourceCalls.map packetCalls).sum) * 8192 +
  256 + 1000000

theorem capture_receiver_bit_units_exact :
    captureReceiverBitUnits = 31330304 := by
  decide

theorem aes_chosen_forgery_accepted_with_whole_run_charge
    (key : State) (nonce : Vector Byte 12)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    let stream := aesStream key nonce
    let auth := authenticationKey key
    let mask := tagMask key nonce
    let left := ciphertext stream leftPlain
    let right := ciphertext stream rightPlain
    let third := ciphertext stream thirdPlain
    let leftTag := tagBlock auth mask aad left
    let rightTag := tagBlock auth mask aad right
    let thirdTag := tagBlock auth mask aad third
    let changed := GCM63ChosenByteMutation63.flipFirst left
    let newBlocks := (GCM63ByteCheckedAttack63.packetFromBytes
      aad changed leftTag).blocks
    ∃ (nonempty : GF128WordPolynomial.trimWords
        (GCM63ByteHostRoute63.byteCoefficientsWithWork
          aad left right leftTag rightTag).1 ≠ [])
      (chosenAad chosenLeft chosenRight chosenLength : Word)
      (forged : GCM63Forgery.Packet),
      GCM63CheckedCertificate63.attackChecked
        (capture key nonce aad leftPlain)
        (capture key nonce aad rightPlain)
        (capture key nonce aad thirdPlain)
        newBlocks
        (capture key nonce aad chosenZero).tag
        (capture key nonce aad chosenHigh).tag
        (GF128Power.inverseWord (chosenLeft ^^^ chosenRight)) =
          some forged ∧
      receiverAccepts key nonce aad changed
        (GF128Bit.fieldToBlock forged.tag) = true ∧
      forged ≠ capture key nonce aad leftPlain ∧
      fourStageBitCharge aad left right third
        leftTag rightTag thirdTag auth mask newBlocks
        chosenAad chosenLeft chosenRight chosenLength nonempty +
          captureReceiverBitUnits <= 2544560049883407 := by
  dsimp only
  obtain ⟨nonempty, chosenAad, chosenLeft, chosenRight, chosenLength,
    forged, result, accepted, fresh, charge⟩ :=
    GCM63AesUniformCostJoin63.aes_chosen_forgery_accepted_with_uniform_cost
      key nonce aad leftPlain rightPlain thirdPlain
      aadLength leftLength rightLength thirdLength leftFirst rightFirst
  refine ⟨nonempty, chosenAad, chosenLeft, chosenRight, chosenLength,
    forged, result, accepted, fresh, ?_⟩
  rw [capture_receiver_bit_units_exact]
  omega

end Cryptopals.GCM63WholeRunWork63
