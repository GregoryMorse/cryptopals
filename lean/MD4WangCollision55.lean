import MD4WangThirdRound55

set_option autoImplicit false

namespace Cryptopals.MD4WangCollision55

abbrev WordBlock := Cryptopals.MD4WordEncoding55.WordBlock

theorem high_bit_add_ne_self (word : BitVec 32) :
    word + 0x80000000 ≠ word := by
  intro same
  have impossible : (0x80000000 : BitVec 32) = 0 := by
    calc
      (0x80000000 : BitVec 32) = word + 0x80000000 - word := by ring
      _ = word - word := by rw [same]
      _ = 0 := by ring
  exact (by decide : (0x80000000 : BitVec 32) ≠ 0) impossible

/-- The high-bit change to word 1 makes the encoded 64-byte messages
    distinct for every starting block, regardless of the path. -/
theorem wang_messages_distinct (block : WordBlock) :
    Cryptopals.MD4Collision.message block.toList ≠
      Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList) := by
  intro same
  have parsed := congrArg
    (fun bytes : List (BitVec 8) =>
      Cryptopals.MerkleDamgard.parseWord false (bytes.drop 4)) same
  rw [Cryptopals.MD4WordEncoding55.parse_message_word_at block.toList 1
      (by simp),
    ← Cryptopals.MD4WordEncoding55.differential_block_words,
    Cryptopals.MD4WordEncoding55.parse_message_word_at
      (Cryptopals.MD4WordEncoding55.differentialBlock block).toList 1
      (by simp)] at parsed
  have delta := Cryptopals.MD4WangFirstDifference55.wang_word_one_difference block
  exact high_bit_add_ne_self block[1] (delta.symm.trans parsed.symm)

/-- The complete 126-condition path suffices for a digest collision. -/
theorem full_path_implies_digest_collision (block : WordBlock)
    (path : Cryptopals.MD4Path55.allConditions.all
      (Cryptopals.MD4Path55.holds block) = true) :
    Cryptopals.MD4.digest (Cryptopals.MD4Collision.message block.toList) =
      Cryptopals.MD4.digest (Cryptopals.MD4Collision.message
        (Cryptopals.MD4Collision.applyWangDifferential block.toList)) := by
  apply Cryptopals.MD4DifferentialSuffix55.equal_after_step_40_implies_digest
  exact Cryptopals.MD4WangThirdRound55.full_path_equal_after_a11 block path

end Cryptopals.MD4WangCollision55
