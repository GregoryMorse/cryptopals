import MD4Path55Core

set_option autoImplicit false

namespace Cryptopals.MD4B5Concrete55

open Cryptopals.MD4Path55
abbrev Word := BitVec 32

def original : Vector Word 16 := Cryptopals.MD4Path55.generatedBlock

def bit29Words : List Word :=
  [0x244f9d37,0x6e4dfc60,0x37b88fcb,0xa08fbe5e,
   0x9776632d,0x9e4a3caa,0xc873a2c8,0xc4b6925f,
   0x0a12cac8,0x4be6d8d9,0x052b6d9b,0x31a163ec,
   0xe25ba961,0x2e6424af,0x3086fc02,0x8069171c]

def bit30Words : List Word :=
  [0x244f9d37,0x6e4dfc60,0x37b88fcb,0xa08fbe5e,
   0x9776632d,0x9e4a3caa,0xc873a2c8,0xc4b6925f,
   0x0a12cac8,0x4be6d8d9,0x052b6d9b,0x51a163ec,
   0xe260a961,0x2e6824af,0x308afc02,0x8070171c]

def flipM11Bit29 : Vector Word 16 :=
  Vector.ofFn (fun index => bit29Words.getD index.val 0)

def flipM11Bit30 : Vector Word 16 :=
  Vector.ofFn (fun index => bit30Words.getD index.val 0)

theorem bit29_changes_m11_as_requested :
    flipM11Bit29[11] = original[11] ^^^ 0x20000000 := by decide

theorem bit30_changes_m11_as_requested :
    flipM11Bit30[11] = original[11] ^^^ 0x40000000 := by decide

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem bit29_keeps_last_four_first_round_outputs :
    (List.range 4).all (fun offset =>
      stepWord flipM11Bit29 (12 + offset) ==
        stepWord original (12 + offset)) = true := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem bit30_keeps_last_four_first_round_outputs :
    (List.range 4).all (fun offset =>
      stepWord flipM11Bit30 (12 + offset) ==
        stepWord original (12 + offset)) = true := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem bit29_keeps_earlier_second_round :
    (List.range 3).all (fun offset =>
      stepWord flipM11Bit29 (16 + offset) ==
        stepWord original (16 + offset)) = true := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem bit30_keeps_earlier_second_round :
    (List.range 3).all (fun offset =>
      stepWord flipM11Bit30 (16 + offset) ==
        stepWord original (16 + offset)) = true := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem m11_bit29_flips_b5_bit29 :
    stepWord flipM11Bit29 19 ^^^ stepWord original 19 =
      (0x20000000 : Word) := by
  decide +kernel

set_option maxRecDepth 4096 in
set_option maxHeartbeats 0 in
theorem m11_bit30_flips_b5_bit31 :
    stepWord flipM11Bit30 19 ^^^ stepWord original 19 =
      (0x80000000 : Word) := by
  decide +kernel

end Cryptopals.MD4B5Concrete55
