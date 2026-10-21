import GCM64PackedGrayWindow

set_option autoImplicit false

/-! Challenge 64's victim caches the effect of the preceding tweak. A Gray
step usually changes one public basis direction; arbitrary jumps use the same
XOR-delta identity. This proves the update independently of cache hits and
eviction policy, provided a cached delta entry has its stated effect. -/
namespace Cryptopals.GCM64OracleDeltaCache

open Cryptopals.GCM64PackedGrayWindow

theorem cached_effect_step {count : Nat} (rows : Fin count → Nat)
    (previous next : BitVec 2176) (stored deltaEffect : BitVec count)
    (storedCorrect : stored = packedRows rows previous)
    (deltaCorrect : deltaEffect = packedRows rows (previous ^^^ next)) :
    stored ^^^ deltaEffect = packedRows rows next := by
  rw [storedCorrect, deltaCorrect, ← packedRows_xor]
  rw [← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem cached_tag_acceptance {count : Nat} (rows : Fin count → Nat)
    (previous next : BitVec 2176) (stored deltaEffect : BitVec count)
    (storedCorrect : stored = packedRows rows previous)
    (deltaCorrect : deltaEffect = packedRows rows (previous ^^^ next)) :
    decide ((stored ^^^ deltaEffect).toNat % 2 ^ 32 = 0) =
      decide ((packedRows rows next).toNat % 2 ^ 32 = 0) := by
  rw [cached_effect_step rows previous next stored deltaEffect
    storedCorrect deltaCorrect]

end Cryptopals.GCM64OracleDeltaCache
