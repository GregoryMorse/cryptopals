import MD4WordEncoding55
import MD4ExecutableSource55
import MD4WangTotalSearch55
import Mathlib.Data.Fintype.EquivFin
import Mathlib.Data.Fintype.BigOperators

set_option autoImplicit false

namespace Cryptopals.MD4SourceByteBridge55

abbrev Words := Vector (BitVec 32) 16
abbrev Bytes := Cryptopals.MerkleDamgard.Block

def decode (input : Bytes) : Words :=
  Cryptopals.MerkleDamgard.words false input

def encode (words : Words) : Bytes :=
  Cryptopals.MD4WordEncoding55.messageBlock words

theorem decode_encode (words : Words) : decode (encode words) = words :=
  Cryptopals.MD4WordEncoding55.words_message_block words

theorem byte_index_in_bounds (index : Fin 16) (offset : Fin 4) :
    index.val * 4 + offset.val < 64 := by
  have wordBound := index.isLt
  have offsetBound := offset.isLt
  omega

/-- This is the exact four-byte, little-endian arithmetic used by the manual
    Python/C# block loaders; indexing never reads beyond the 64-byte input. -/
theorem decode_word_formula (input : Bytes) (index : Fin 16) :
    (decode input)[index.val] = BitVec.ofNat 32
      ((input.toList.getD (index.val * 4) 0).toNat +
       (input.toList.getD (index.val * 4 + 1) 0).toNat * 256 +
       (input.toList.getD (index.val * 4 + 2) 0).toNat * 65536 +
       (input.toList.getD (index.val * 4 + 3) 0).toNat * 16777216) := by
  simp [decode, Cryptopals.MerkleDamgard.words,
    Cryptopals.MerkleDamgard.parseWord, List.getD]

theorem encode_injective : Function.Injective encode := by
  intro left right same
  have parsed := congrArg decode same
  simpa only [decode_encode] using parsed

private instance bitvecFintype (width : Nat) : Fintype (BitVec width) :=
  Fintype.ofEquiv (Fin (2 ^ width))
    ⟨BitVec.ofFin, BitVec.toFin, by intro value; simp,
      by intro value; simp⟩

private def vectorEquiv (α : Type) (count : Nat) :
    Vector α count ≃ (Fin count → α) where
  toFun := fun vector index => vector[index.val]
  invFun := Vector.ofFn
  left_inv := by
    intro vector
    apply Vector.ext
    intro index within
    simp
  right_inv := by
    intro function
    funext index
    simp

private instance vectorFintype (α : Type) [Fintype α] (count : Nat) :
    Fintype (Vector α count) :=
  Fintype.ofEquiv (Fin count → α) (vectorEquiv α count).symm

private theorem vector_card (α : Type) [Fintype α] (count : Nat) :
    Fintype.card (Vector α count) = Fintype.card α ^ count := by
  rw [Fintype.card_congr (vectorEquiv α count), Fintype.card_fun]
  simp

private theorem bitvec_card (width : Nat) :
    Fintype.card (BitVec width) = 2 ^ width := by
  let equiv : BitVec width ≃ Fin (2 ^ width) :=
    ⟨BitVec.toFin, BitVec.ofFin, by intro value; simp,
      by intro value; simp⟩
  simpa using Fintype.card_congr equiv

private theorem same_card : Fintype.card Words = Fintype.card Bytes := by
  simp only [Words, Bytes, Cryptopals.MerkleDamgard.Block,
    vector_card, bitvec_card]
  norm_num [← pow_mul]

theorem encode_surjective : Function.Surjective encode :=
  ((Fintype.bijective_iff_injective_and_card encode).2
    ⟨encode_injective, same_card⟩).2

/-- Every 64-byte source input is reconstructed exactly after decoding to the
    sixteen little-endian words used by the modifier. -/
theorem encode_decode (input : Bytes) : encode (decode input) = input := by
  obtain ⟨words, exactInput⟩ := encode_surjective input
  rw [← exactInput, decode_encode]

def prepareBytes (input : Bytes) : Option Bytes :=
  (Cryptopals.MD4ExecutableSource55.sourceProgram (decode input)).map encode

theorem prepare_bytes_reparse (input : Bytes) :
    (prepareBytes input).map decode =
      Cryptopals.MD4ExecutableSource55.sourceProgram (decode input) := by
  unfold prepareBytes
  cases Cryptopals.MD4ExecutableSource55.sourceProgram (decode input) with
  | none => rfl
  | some prepared => simp [decode_encode]

theorem prepare_bytes_succeeds (input : Bytes) :
    ∃ prepared, prepareBytes input = some prepared := by
  obtain ⟨prepared, source, _, _⟩ :=
    Cryptopals.MD4ExecutableSource55.source_program_succeeds_with_path_and_shields
      (decode input)
  exact ⟨encode prepared, by simp [prepareBytes, source]⟩

theorem prepare_bytes_uses_host_late (input : Bytes) :
    ∃ beforeA6,
      prepareBytes input = some
        (encode (Cryptopals.MD4ExecutableSource55.hostLate beforeA6)) := by
  obtain ⟨_, beforeA6, _, _, source⟩ :=
    Cryptopals.MD4ExecutableSource55.source_program_uses_host_late
      (decode input)
  exact ⟨beforeA6, by simp [prepareBytes, source]⟩

def attemptBytes (input : Bytes) : Option (Nat × Bytes) :=
  (Cryptopals.MD4WangTotalSearch55.attempt (decode input)).map
    fun result => (result.1, encode result.2)

theorem attempt_bytes_reparse (input : Bytes) :
    (attemptBytes input).map (fun result => (result.1, decode result.2)) =
      Cryptopals.MD4WangTotalSearch55.attempt (decode input) := by
  unfold attemptBytes
  cases attempted : Cryptopals.MD4WangTotalSearch55.attempt (decode input) with
  | none => rfl
  | some result =>
      cases result with
      | mk index candidate => simp [decode_encode]

theorem attempt_bytes_sound (input candidate : Bytes) (index : Nat)
    (found : attemptBytes input = some (index, candidate)) :
    Cryptopals.MD4NaitoSearch55.acceptedPair (decode candidate) := by
  have reparsed := congrArg
    (Option.map (fun result : Nat × Bytes => (result.1, decode result.2))) found
  rw [attempt_bytes_reparse] at reparsed
  exact Cryptopals.MD4WangTotalSearch55.attempt_sound (decode input)
    (index, decode candidate) reparsed

def partnerBytes (candidate : Bytes) : Bytes :=
  encode (Cryptopals.MD4WordEncoding55.differentialBlock (decode candidate))

/-- A returned 64-byte candidate and its Wang partner are distinct and have
    equal fully padded MD4 digests, stated directly on the transmitted bytes. -/
theorem attempt_bytes_collision (input candidate : Bytes) (index : Nat)
    (found : attemptBytes input = some (index, candidate)) :
    candidate.toList ≠ (partnerBytes candidate).toList ∧
    Cryptopals.MD4.digest candidate.toList =
      Cryptopals.MD4.digest (partnerBytes candidate).toList := by
  have accepted := attempt_bytes_sound input candidate index found
  have left : candidate.toList =
      Cryptopals.MD4Collision.message (decode candidate).toList := by
    calc
      candidate.toList = (encode (decode candidate)).toList :=
        congrArg Vector.toList (encode_decode candidate).symm
      _ = Cryptopals.MD4Collision.message (decode candidate).toList :=
        Cryptopals.MD4WordEncoding55.message_block_bytes _
  have right : (partnerBytes candidate).toList =
      Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential
          (decode candidate).toList) := by
    change (Cryptopals.MD4WordEncoding55.messageBlock
      (Cryptopals.MD4WordEncoding55.differentialBlock
        (decode candidate))).toList = _
    rw [Cryptopals.MD4WordEncoding55.message_block_bytes,
      Cryptopals.MD4WordEncoding55.differential_block_words]
  rw [left, right]
  exact ⟨accepted.2.1, accepted.2.2⟩

end Cryptopals.MD4SourceByteBridge55
