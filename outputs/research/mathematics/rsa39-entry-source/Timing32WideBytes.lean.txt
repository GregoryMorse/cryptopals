import Timing32WideWord
import Timing32FixtureEntropy
import Mathlib.Tactic.Ring

/-! Manual big-endian byte assembly used by the Python and C# certified
Challenge 32 routes. The OS byte law remains an explicit external premise. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor

private def byteFold (start : ℕ) (bytes : List Byte) : ℕ :=
  bytes.foldl (fun value byte => 256 * value + byte.toNat) start

theorem byte_fold_start (bytes : List Byte) (start : ℕ) :
    byteFold start bytes = 256 ^ bytes.length * start + byteFold 0 bytes := by
  induction bytes generalizing start with
  | nil => simp [byteFold]
  | cons head tail ih =>
    simp only [byteFold, List.foldl_cons, List.length_cons] at *
    rw [ih (256 * start + head.toNat)]
    simp only [mul_zero, zero_add]
    rw [ih head.toNat, pow_succ]
    ring

def wideByteWord (bytes : List Byte) : ℕ := byteFold 0 bytes

theorem wide_byte_word_append (left right : List Byte) :
    wideByteWord (left ++ right) =
      256 ^ right.length * wideByteWord left + wideByteWord right := by
  simp only [wideByteWord, byteFold, List.foldl_append]
  exact byte_fold_start right (left.foldl (fun value byte => 256 * value + byte.toNat) 0)

theorem wide_byte_word_lt (bytes : List Byte) :
    wideByteWord bytes < 256 ^ bytes.length := by
  induction bytes using List.reverseRecOn with
  | nil => norm_num [wideByteWord, byteFold]
  | append_singleton prior last ih =>
    rw [wide_byte_word_append]
    simp only [List.length_append, List.length_singleton, pow_succ]
    have singleton : wideByteWord [last] = last.toNat := by
      simp [wideByteWord, byteFold]
    rw [singleton]
    have byteRange : last.toNat < 256 := last.isLt
    omega

theorem wide_byte_word_24_lt (bytes : List Byte)
    (length : bytes.length = 24) : wideByteWord bytes < 2 ^ 192 := by
  have range := wide_byte_word_lt bytes
  rw [length] at range
  norm_num at range ⊢
  exact range

/-- Three eight-byte chunks have precisely the whole-word interpretation
used by the Python loop and the C# high/middle/low Horner reduction. -/
theorem wide_byte_word_three_limbs (high middle low : List Byte)
    (_hh : high.length = 8) (hm : middle.length = 8)
    (hl : low.length = 8) :
    wideByteWord (high ++ middle ++ low) =
      wideLimbWord (wideByteWord high) (wideByteWord middle)
        (wideByteWord low) := by
  rw [wide_byte_word_append (high ++ middle) low]
  rw [wide_byte_word_append high middle]
  rw [hl, hm]
  have radix : (256 : ℕ) ^ 8 = 2 ^ 64 := by decide
  rw [radix]
  unfold wideLimbWord
  have squared : (2 ^ 64 : ℕ) * 2 ^ 64 = 2 ^ 128 := by
    rw [← pow_add]
  calc
    _ = wideByteWord high * (2 ^ 64 * 2 ^ 64) +
        wideByteWord middle * 2 ^ 64 + wideByteWord low := by omega
    _ = _ := by rw [squared]

end Cryptopals.NoisyTimingBudget
