import GCM63CaptureModel63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! AES-128 and the 96-bit GCM nonce fast path instantiate the abstract
deterministic CTR stream used by the chosen-capture theorem. -/
namespace Cryptopals.GCM63AesCounterModel63

abbrev Byte := ByteBlock128.Byte
abbrev Word := GF128Bit.Word
abbrev State := AES128.State

/-- Big-endian low counter word, after the fixed 96-bit nonce. -/
def counterState (nonce : Vector Byte 12) (counter : Nat) : State :=
  Vector.ofFn fun index =>
    if h : index.val < 12 then nonce[index.val]
    else BitVec.ofNat 8
      (counter / 2 ^ (8 * (15 - index.val)))

theorem counter_prefix (nonce : Vector Byte 12) (counter : Nat)
    (index : Fin 12) :
    (counterState nonce counter)[index.val] = nonce[index.val] := by
  simp [counterState, index.isLt]

theorem counter_tail (nonce : Vector Byte 12) (counter : Nat)
    (index : Fin 4) :
    (counterState nonce counter)[12 + index.val] =
      BitVec.ofNat 8 (counter / 2 ^ (8 * (3 - index.val))) := by
  have large : ¬(12 + index.val < 12) := by omega
  have shift : 15 - (12 + index.val) = 3 - index.val := by omega
  simp [counterState, large, shift]

def stateToField (state : State) : Word :=
  GF128Bit.blockToField
    ((ByteBlock128.blocks state.toList).getD 0 0)

theorem state_to_field_uses_full_block (state : State) :
    ∃ block : Word,
      ByteBlock128.blocks state.toList = [block] ∧
      stateToField state = GF128Bit.blockToField block := by
  have count : (ByteBlock128.blocks state.toList).length = 1 := by
    rw [ByteBlock128.block_count]
    simp
  cases h : ByteBlock128.blocks state.toList with
  | nil => simp [h] at count
  | cons block rest =>
      cases rest with
      | nil =>
          refine ⟨block, rfl, ?_⟩
          simp [stateToField, h]
      | cons second tail => simp [h] at count

/-- Counter 1 is J0; CTR encryption begins with counter 2. -/
def aesStream (key : State) (nonce : Vector Byte 12)
    (offset : Nat) : Byte :=
  (AES128.encrypt key
    (counterState nonce ((2 + offset / 16) % 2 ^ 32)))[offset % 16]

def authenticationKey (key : State) : Word :=
  stateToField (AES128.encrypt key (Vector.replicate 16 0))

def tagMask (key : State) (nonce : Vector Byte 12) : Word :=
  stateToField (AES128.encrypt key (counterState nonce 1))

theorem first_counter (key : State) (nonce : Vector Byte 12) :
    aesStream key nonce 0 =
      (AES128.encrypt key (counterState nonce 2))[0] := by
  simp [aesStream]

theorem second_counter (key : State) (nonce : Vector Byte 12) :
    aesStream key nonce 16 =
      (AES128.encrypt key (counterState nonce 3))[0] := by
  simp [aesStream]

theorem third_counter (key : State) (nonce : Vector Byte 12) :
    aesStream key nonce 32 =
      (AES128.encrypt key (counterState nonce 4))[0] := by
  simp [aesStream]

def capture (key : State) (nonce : Vector Byte 12)
    (aad plaintext : List Byte) : GCM63Forgery.Packet :=
  GCM63CaptureModel63.capture
    (aesStream key nonce)
    (authenticationKey key) (tagMask key nonce)
    aad plaintext

theorem capture_authentic (key : State) (nonce : Vector Byte 12)
    (aad plaintext : List Byte) :
    GCM63Forgery.authentic (authenticationKey key) (tagMask key nonce)
      (capture key nonce aad plaintext) :=
  GCM63CaptureModel63.capture_authentic
    (aesStream key nonce) (authenticationKey key)
    (tagMask key nonce) aad plaintext

theorem aes_chosen_capture_recovers_and_forges
    (key : State) (nonce : Vector Byte 12)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    ∃ leftWord rightWord : Word,
      ∃ forged : GCM63Forgery.Packet,
        (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
          leftWord rightWord
          (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
          (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag).1 =
            authenticationKey key ∧
        (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
          leftWord rightWord
          (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
          (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag).2 ≤
            44220672 ∧
        GCM63CheckedCertificate63.attackChecked
          (capture key nonce aad leftPlain)
          (capture key nonce aad rightPlain)
          (capture key nonce aad thirdPlain)
          (GCM63ByteCheckedAttack63.packetFromBytes aad
            (GCM63ChosenByteMutation63.flipFirst
              (GCM63CaptureModel63.ciphertext
                (aesStream key nonce) leftPlain))
            (GCM63CaptureModel63.tagBlock
              (authenticationKey key) (tagMask key nonce)
              aad (GCM63CaptureModel63.ciphertext
                (aesStream key nonce) leftPlain))).blocks
          (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
          (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag
          (GF128Power.inverseWord (leftWord ^^^ rightWord)) =
            some forged ∧
        GCM63Forgery.authentic (authenticationKey key)
          (tagMask key nonce) forged ∧
        forged ≠ capture key nonce aad leftPlain := by
  exact GCM63CaptureModel63.captured_chosen_attack_recovers_and_forges
    (aesStream key nonce) (authenticationKey key) (tagMask key nonce)
    aad leftPlain rightPlain thirdPlain
    aadLength leftLength rightLength thirdLength
    leftFirst rightFirst

theorem ctr_roundtrip (key : State) (nonce : Vector Byte 12)
    (data : List Byte) :
    GCM63CaptureModel63.ciphertext (aesStream key nonce)
      (GCM63CaptureModel63.ciphertext (aesStream key nonce) data) =
        data :=
  CTR.applyStream_twice (aesStream key nonce) 0 data

/-- The full-tag receiver operation in both manual GCM hosts. -/
def receiverAccepts (key : State) (nonce : Vector Byte 12)
    (aad data : List Byte) (tag : Word) : Bool :=
  let plaintext := GCM63CaptureModel63.ciphertext
    (aesStream key nonce) data
  let reconstructed := GCM63CaptureModel63.ciphertext
    (aesStream key nonce) plaintext
  decide (reconstructed = data) &&
    decide (GCM63CaptureModel63.tagBlock
      (authenticationKey key) (tagMask key nonce)
      aad reconstructed = tag)

theorem tag_block_eq_iff_authentic
    (key : State) (nonce : Vector Byte 12)
    (aad data : List Byte) (tag : Word) :
    GCM63CaptureModel63.tagBlock
      (authenticationKey key) (tagMask key nonce) aad data = tag ↔
    GCM63Forgery.authentic (authenticationKey key)
      (tagMask key nonce)
      (GCM63ByteCheckedAttack63.packetFromBytes aad data tag) := by
  unfold GCM63Forgery.authentic
  rw [GCM63CaptureModel63.packet_tag]
  change GF128Bit.fieldToBlock
      (tagMask key nonce ^^^
        GCMNonceReuse.ghashWords (authenticationKey key)
          (GCM63ByteCheckedAttack63.packetFromBytes
            aad data tag).blocks) = tag ↔
    GF128Bit.blockToField tag =
      tagMask key nonce ^^^
        GCMNonceReuse.ghashWords (authenticationKey key)
          (GCM63ByteCheckedAttack63.packetFromBytes
            aad data tag).blocks
  constructor
  · intro h
    have fieldEq := congrArg GF128Bit.blockToField h
    simpa only [GF128Bit.blockToField_fieldToBlock] using fieldEq.symm
  · intro h
    have blockEq := congrArg GF128Bit.fieldToBlock h
    simpa only [GF128Bit.fieldToBlock_blockToField] using blockEq.symm

theorem receiver_accepts_iff_authentic
    (key : State) (nonce : Vector Byte 12)
    (aad data : List Byte) (tag : Word) :
    receiverAccepts key nonce aad data tag = true ↔
    GCM63Forgery.authentic (authenticationKey key)
      (tagMask key nonce)
      (GCM63ByteCheckedAttack63.packetFromBytes aad data tag) := by
  simpa [receiverAccepts, ctr_roundtrip] using
    (tag_block_eq_iff_authentic key nonce aad data tag)

theorem receiver_accepts_authentic_packet
    (key : State) (nonce : Vector Byte 12)
    (aad data : List Byte) (packet : GCM63Forgery.Packet)
    (sameBlocks : packet.blocks =
      (GCM63ByteCheckedAttack63.packetFromBytes aad data 0).blocks)
    (authentic : GCM63Forgery.authentic
      (authenticationKey key) (tagMask key nonce) packet) :
    receiverAccepts key nonce aad data
      (GF128Bit.fieldToBlock packet.tag) = true := by
  apply (receiver_accepts_iff_authentic key nonce aad data
    (GF128Bit.fieldToBlock packet.tag)).2
  unfold GCM63Forgery.authentic at authentic ⊢
  rw [GCM63CaptureModel63.packet_tag,
    GF128Bit.blockToField_fieldToBlock]
  change packet.tag =
    tagMask key nonce ^^^
      GCMNonceReuse.ghashWords (authenticationKey key)
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad data 0).blocks
  rw [← sameBlocks]
  exact authentic

theorem checked_attack_some_blocks
    (left right third : GCM63Forgery.Packet)
    (newBlocks : List Word)
    (chosenLeftTag chosenRightTag inverse : Word)
    (forged : GCM63Forgery.Packet)
    (result : GCM63CheckedCertificate63.attackChecked
      left right third newBlocks
      chosenLeftTag chosenRightTag inverse = some forged) :
    forged.blocks = newBlocks := by
  unfold GCM63CheckedCertificate63.attackChecked at result
  cases root : GCM63CheckedCertificate63.recoverChecked
      left.blocks right.blocks third.blocks
      left.tag right.tag third.tag
      (GF128WordRoot.chosenOneBlockCertificate
        chosenLeftTag chosenRightTag inverse) with
  | none => simp [root] at result
  | some candidate =>
      have packetEq :
          GCM63Forgery.forge candidate left newBlocks = forged := by
        simpa [root] using result
      exact (congrArg GCM63Forgery.Packet.blocks packetEq).symm

theorem aes_chosen_forgery_accepted_by_receiver
    (key : State) (nonce : Vector Byte 12)
    (aad leftPlain rightPlain thirdPlain : List Byte)
    (aadLength : aad.length = 9)
    (leftLength : leftPlain.length = 48)
    (rightLength : rightPlain.length = 48)
    (thirdLength : thirdPlain.length = 48)
    (leftFirst : leftPlain[0]'(by omega) = (84 : Byte))
    (rightFirst : rightPlain[0]'(by omega) = (65 : Byte)) :
    ∃ leftWord rightWord : Word,
      ∃ forged : GCM63Forgery.Packet,
        (GCM63OneBlockBitWork63.recoverOneBlockWithFullWork
          leftWord rightWord
          (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
          (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag).1 =
            authenticationKey key ∧
        GCM63CheckedCertificate63.attackChecked
          (capture key nonce aad leftPlain)
          (capture key nonce aad rightPlain)
          (capture key nonce aad thirdPlain)
          (GCM63ByteCheckedAttack63.packetFromBytes aad
            (GCM63ChosenByteMutation63.flipFirst
              (GCM63CaptureModel63.ciphertext
                (aesStream key nonce) leftPlain))
            (GCM63CaptureModel63.tagBlock
              (authenticationKey key) (tagMask key nonce)
              aad (GCM63CaptureModel63.ciphertext
                (aesStream key nonce) leftPlain))).blocks
          (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
          (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag
          (GF128Power.inverseWord (leftWord ^^^ rightWord)) =
            some forged ∧
        receiverAccepts key nonce aad
          (GCM63ChosenByteMutation63.flipFirst
            (GCM63CaptureModel63.ciphertext
              (aesStream key nonce) leftPlain))
          (GF128Bit.fieldToBlock forged.tag) = true ∧
        forged ≠ capture key nonce aad leftPlain := by
  obtain ⟨leftWord, rightWord, forged, recovered, _,
    result, authentic, fresh⟩ :=
      aes_chosen_capture_recovers_and_forges key nonce
        aad leftPlain rightPlain thirdPlain
        aadLength leftLength rightLength thirdLength
        leftFirst rightFirst
  let changed := GCM63ChosenByteMutation63.flipFirst
    (GCM63CaptureModel63.ciphertext (aesStream key nonce) leftPlain)
  have blocksEq := checked_attack_some_blocks
    (capture key nonce aad leftPlain)
    (capture key nonce aad rightPlain)
    (capture key nonce aad thirdPlain)
    (GCM63ByteCheckedAttack63.packetFromBytes aad changed
      (GCM63CaptureModel63.tagBlock
        (authenticationKey key) (tagMask key nonce) aad
        (GCM63CaptureModel63.ciphertext
          (aesStream key nonce) leftPlain))).blocks
    (capture key nonce aad GCM63CaptureModel63.chosenZero).tag
    (capture key nonce aad GCM63CaptureModel63.chosenHigh).tag
    (GF128Power.inverseWord (leftWord ^^^ rightWord))
    forged result
  have blocksZero :
      forged.blocks =
        (GCM63ByteCheckedAttack63.packetFromBytes
          aad changed 0).blocks := by
    simpa [GCM63ByteCheckedAttack63.packetFromBytes] using blocksEq
  have acceptedRaw :=
    receiver_accepts_authentic_packet key nonce aad changed
      forged blocksZero authentic
  exact ⟨leftWord, rightWord, forged, recovered,
    result, acceptedRaw, fresh⟩

end Cryptopals.GCM63AesCounterModel63