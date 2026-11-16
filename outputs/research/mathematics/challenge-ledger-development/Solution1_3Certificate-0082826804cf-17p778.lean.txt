import Solution1_3

namespace Cryptopals.SingleByteXor
open Cryptopals.FixedXor

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem challenge3_unique :
    ∀ candidate : Byte, candidate ≠ 0x58 →
      score ciphertext candidate < score ciphertext 0x58 := by decide

theorem challenge3_key : recover ciphertext = 0x58 :=
  recover_if_unique ciphertext 0x58 challenge3_unique

end Cryptopals.SingleByteXor
