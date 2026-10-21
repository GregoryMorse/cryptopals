import Solution7_55

namespace Cryptopals.MD4Generated55

open Cryptopals.MD4Collision

def generatedLeft : List Word :=
  [0x244f9d37,0x6e4dfc60,0x37b88fcb,0xa08fbe5e,
   0x9776632d,0x9e4a3caa,0xc873a2c8,0xc4b6925f,
   0x0a12cac8,0x4be6d8d9,0x052b6d9b,0x11a163ec,
   0xe25ca961,0x2e6424af,0x3086fc02,0x806a171c]

def generatedRight : List Word :=
  [
  0x244f9d37,0xee4dfc60,0xa7b88fcb,0xa08fbe5e,
   0x9776632d,0x9e4a3caa,0xc873a2c8,0xc4b6925f,
   0x0a12cac8,0x4be6d8d9,0x052b6d9b,0x11a163ec,
   0xe25ba961,0x2e6424af,0x3086fc02,0x806a171c]

def generatedDigest : Cryptopals.MD4.State :=
  ⟨#[0x7fad7f58,0xfc4394ef,0x572e7fcb,0xbe5f3d8b], by rfl⟩

theorem generated_partner_is_differential :
    applyWangDifferential generatedLeft = generatedRight := by decide

theorem generated_messages_distinct :
    message generatedLeft ≠ message generatedRight := by decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem generated_fixture_collision :
    Cryptopals.MD4.digest (message generatedLeft) = generatedDigest ∧
    Cryptopals.MD4.digest (message generatedRight) = generatedDigest := by
  decide +kernel

end Cryptopals.MD4Generated55
