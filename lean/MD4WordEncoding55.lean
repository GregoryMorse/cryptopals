import MD4CollisionBridge55
import Solution7_55
import Mathlib.Tactic.NormNum

set_option autoImplicit false

namespace Cryptopals.MD4WordEncoding55

abbrev WordBlock := Vector (BitVec 32) 16

private theorem reassemble_four_bytes
    (n a b c d q₁ q₂ q₃ : Nat)
    (first : a + 256 * q₁ = n)
    (second : b + 256 * q₂ = q₁)
    (third : c + 256 * q₃ = q₂)
    (last : d = q₃) :
    a + b * 256 + c * 65536 + d * 16777216 = n := by
  omega

/-- The four low-to-high byte values reconstruct any 32-bit word. -/
theorem encoded_word_reassembles (word : BitVec 32) :
    BitVec.ofNat 32
      (word.toNat % 256 + word.toNat >>> 8 % 256 * 256 +
        word.toNat >>> 16 % 256 * 65536 +
        word.toNat >>> 24 % 256 * 16777216) = word := by
  simp only [Nat.shiftRight_eq_div_pow]
  norm_num
  have bound : word.toNat < 4294967296 := by simpa using word.isLt
  have top : word.toNat / 16777216 < 256 := by
    apply (Nat.div_lt_iff_lt_mul (by decide)).2
    omega
  have second : word.toNat / 256 % 256 + 256 * (word.toNat / 65536) =
      word.toNat / 256 := by
    simpa [Nat.div_div_eq_div_mul] using Nat.mod_add_div (word.toNat / 256) 256
  have third : word.toNat / 65536 % 256 + 256 * (word.toNat / 16777216) =
      word.toNat / 65536 := by
    simpa [Nat.div_div_eq_div_mul] using Nat.mod_add_div (word.toNat / 65536) 256
  have split := reassemble_four_bytes word.toNat
    (word.toNat % 256) (word.toNat / 256 % 256)
    (word.toNat / 65536 % 256) (word.toNat / 16777216 % 256)
    (word.toNat / 256) (word.toNat / 65536) (word.toNat / 16777216)
    (Nat.mod_add_div word.toNat 256) second third (Nat.mod_eq_of_lt top)
  rw [split, BitVec.ofNat_toNat, BitVec.setWidth_eq]

private theorem word_bytes_explicit (word : BitVec 32) :
    Cryptopals.MD4Collision.wordBytes word =
      [BitVec.ofNat 8 word.toNat,
       BitVec.ofNat 8 (word.toNat >>> 8),
       BitVec.ofNat 8 (word.toNat >>> 16),
       BitVec.ofNat 8 (word.toNat >>> 24)] := by
  unfold Cryptopals.MD4Collision.wordBytes
  simp only [show List.range 4 = [0, 1, 2, 3] by decide,
    List.map_cons, List.map_nil]
  rfl

/-- The MD4 little-endian parser exactly inverts the source word encoder. -/
theorem parse_word_bytes (word : BitVec 32) :
    Cryptopals.MerkleDamgard.parseWord false
      (Cryptopals.MD4Collision.wordBytes word) = word := by
  rw [word_bytes_explicit]
  simp only [Cryptopals.MerkleDamgard.parseWord,
    List.getD_cons_zero, List.getD_cons_succ,
    BitVec.toNat_ofNat]
  exact encoded_word_reassembles word

theorem parse_word_bytes_append (word : BitVec 32)
    (suffix : List (BitVec 8)) :
    Cryptopals.MerkleDamgard.parseWord false
      (Cryptopals.MD4Collision.wordBytes word ++ suffix) = word := by
  rw [word_bytes_explicit]
  simp only [List.cons_append, List.nil_append,
    Cryptopals.MerkleDamgard.parseWord,
    List.getD_cons_zero, List.getD_cons_succ,
    BitVec.toNat_ofNat]
  exact encoded_word_reassembles word

theorem word_bytes_length (word : BitVec 32) :
    (Cryptopals.MD4Collision.wordBytes word).length = 4 := by
  simp [Cryptopals.MD4Collision.wordBytes]

theorem message_drop_words (words : List (BitVec 32)) (index : Nat) :
    (Cryptopals.MD4Collision.message words).drop (index * 4) =
      Cryptopals.MD4Collision.message (words.drop index) := by
  induction index generalizing words with
  | zero => simp
  | succ prior inductionHypothesis =>
    cases words with
    | nil => simp [Cryptopals.MD4Collision.message]
    | cons word rest =>
      calc
        (Cryptopals.MD4Collision.message (word :: rest)).drop
            ((prior + 1) * 4) =
            (Cryptopals.MD4Collision.message rest).drop (prior * 4) := by
              simp only [Cryptopals.MD4Collision.message, List.flatMap_cons,
                Nat.succ_mul]
              rw [Nat.add_comm (prior * 4) 4]
              simpa only [word_bytes_length] using
                (List.drop_length_add_append (l₁ := Cryptopals.MD4Collision.wordBytes word)
                  (l₂ := List.flatMap Cryptopals.MD4Collision.wordBytes rest)
                  (i := prior * 4))
        _ = Cryptopals.MD4Collision.message (rest.drop prior) :=
          inductionHypothesis rest
        _ = Cryptopals.MD4Collision.message ((word :: rest).drop (prior + 1)) := by
          rfl

theorem parse_message_word_at (words : List (BitVec 32)) (index : Nat)
    (within : index < words.length) :
    Cryptopals.MerkleDamgard.parseWord false
      ((Cryptopals.MD4Collision.message words).drop (index * 4)) =
        words[index] := by
  rw [message_drop_words, List.drop_eq_getElem_cons within]
  simp only [Cryptopals.MD4Collision.message, List.flatMap_cons]
  exact parse_word_bytes_append words[index]
    (List.flatMap Cryptopals.MD4Collision.wordBytes (words.drop (index + 1)))

theorem message_length (block : WordBlock) :
    (Cryptopals.MD4Collision.message block.toList).length = 64 := by
  simp [Cryptopals.MD4Collision.message, word_bytes_length,
    List.map_const']

def messageBlock (block : WordBlock) : Cryptopals.MerkleDamgard.Block :=
  ⟨(Cryptopals.MD4Collision.message block.toList).toArray,
    by simp [message_length]⟩

theorem message_block_bytes (block : WordBlock) :
    (messageBlock block).toList =
      Cryptopals.MD4Collision.message block.toList := by
  rfl

theorem words_message_block (block : WordBlock) :
    Cryptopals.MerkleDamgard.words false (messageBlock block) = block := by
  apply Vector.ext
  intro index within
  simp only [Cryptopals.MerkleDamgard.words, Vector.getElem_ofFn]
  rw [message_block_bytes,
    parse_message_word_at block.toList index (by simpa using within)]
  rfl

def differentialBlock (block : WordBlock) : WordBlock :=
  ⟨(Cryptopals.MD4Collision.applyWangDifferential block.toList).toArray,
    by simp [Cryptopals.MD4Collision.applyWangDifferential]⟩

theorem differential_block_words (block : WordBlock) :
    (differentialBlock block).toList =
      Cryptopals.MD4Collision.applyWangDifferential block.toList := by
  rfl

def wordTraceFinal (block : WordBlock) : Cryptopals.MD4.State :=
  (List.range 48).foldl
    (fun state index => Cryptopals.MD4.roundStep state
      (index / 16) (index % 16) block)
    Cryptopals.MD4.initial

theorem encoded_trace_eq_word_trace (block : WordBlock) :
    Cryptopals.MD4CollisionBridge55.traceFinal (messageBlock block) =
      wordTraceFinal block := by
  simp only [Cryptopals.MD4CollisionBridge55.traceFinal,
    wordTraceFinal, words_message_block]

/-- Trace equality on the actual encoded Wang pair is enough for the
    end-to-end, fully padded MD4 collision checked by the host solvers. -/
theorem equal_candidate_traces_imply_digest (candidate : WordBlock)
    (same : Cryptopals.MD4CollisionBridge55.traceFinal (messageBlock candidate) =
      Cryptopals.MD4CollisionBridge55.traceFinal
        (messageBlock (differentialBlock candidate))) :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message candidate.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)) := by
  rw [← message_block_bytes candidate,
    ← differential_block_words candidate,
    ← message_block_bytes (differentialBlock candidate)]
  exact Cryptopals.MD4CollisionBridge55.equal_trace_implies_equal_digest
    (messageBlock candidate) (messageBlock (differentialBlock candidate)) same

/-- The exact remaining mathematical target is equality of the two word
    traces after the Wang differential; byte encoding and padding are proved. -/
theorem equal_word_traces_imply_digest (candidate : WordBlock)
    (same : wordTraceFinal candidate =
      wordTraceFinal (differentialBlock candidate)) :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message candidate.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential candidate.toList)) := by
  apply equal_candidate_traces_imply_digest
  simpa only [encoded_trace_eq_word_trace] using same

end Cryptopals.MD4WordEncoding55
