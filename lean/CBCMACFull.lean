import Solution7_49

namespace Cryptopals.CBCMACForgery
open Cryptopals.CBC

/-- The CBC-MAC transition uses the handwritten AES-128 primitive. -/
def aesStep (key state block : Block) : Block :=
  Cryptopals.AES128.encrypt key (xorBlock block state)

def aesMac (key iv : Block) (blocks : List Block) : Block :=
  foldMac (aesStep key) iv blocks

/-- Changing the first plaintext block and compensating the transmitted IV
    preserves the whole MAC, for any key and any subsequent blocks. -/
theorem variable_iv_full_forgery (key original replacement iv : Block)
    (suffix : List Block) :
    aesMac key iv (original :: suffix) =
      aesMac key (xorBlock iv (xorBlock original replacement))
        (replacement :: suffix) := by
  unfold aesMac foldMac aesStep
  simp only [List.foldl_cons]
  rw [variable_iv_preserves_first_input]

/-- Fixed-zero-IV length extension: an attacker who has two valid tags can
    reuse the controlled tag after splicing the victim's complete blocks. -/
theorem fixed_iv_full_forgery (key zero victimTag controlledFirst : Block)
    (victim suffix : List Block)
    (victimEnds : aesMac key zero victim = victimTag)
    (zeroNeutral : xorBlock controlledFirst zero = controlledFirst) :
    aesMac key zero (victim ++
        xorBlock controlledFirst victimTag :: suffix) =
      aesMac key zero (controlledFirst :: suffix) := by
  change foldMac (aesStep key) zero
      (victim ++ xorBlock controlledFirst victimTag :: suffix) =
    foldMac (aesStep key) zero (controlledFirst :: suffix)
  change foldMac (aesStep key) zero victim = victimTag at victimEnds
  rw [foldMac_append, victimEnds]
  simp only [foldMac, List.foldl_cons]
  change foldMac (aesStep key)
    (Cryptopals.AES128.encrypt key
      (xorBlock (xorBlock controlledFirst victimTag) victimTag)) suffix =
    foldMac (aesStep key)
      (Cryptopals.AES128.encrypt key (xorBlock controlledFirst zero)) suffix
  rw [xorBlock_twice, zeroNeutral]

/-- The actual fixed IV is sixteen zero bytes. -/
def zeroIV : Block := Vector.replicate 16 0

theorem xor_zero_iv (block : Block) : xorBlock block zeroIV = block := by
  apply Vector.ext
  intro index bound
  simp [xorBlock, zeroIV]

theorem fixed_zero_iv_forgery (key victimTag controlledFirst : Block)
    (victim suffix : List Block)
    (victimEnds : aesMac key zeroIV victim = victimTag) :
    aesMac key zeroIV (victim ++
        xorBlock controlledFirst victimTag :: suffix) =
      aesMac key zeroIV (controlledFirst :: suffix) :=
  fixed_iv_full_forgery key zeroIV victimTag controlledFirst victim suffix
    victimEnds (xor_zero_iv controlledFirst)

/-- A complete-block chosen prefixBlocks can be bridged into the first block of
    any original message; the remaining original blocks then share its tag. -/
theorem chosen_prefix_collision (key zero prefixTag originalFirst : Block)
    (prefixBlocks suffix : List Block)
    (prefixEnds : aesMac key zero prefixBlocks = prefixTag)
    (zeroNeutral : xorBlock originalFirst zero = originalFirst) :
    aesMac key zero (prefixBlocks ++ xorBlock prefixTag originalFirst :: suffix) =
      aesMac key zero (originalFirst :: suffix) := by
  change foldMac (aesStep key) zero
      (prefixBlocks ++ xorBlock prefixTag originalFirst :: suffix) =
    foldMac (aesStep key) zero (originalFirst :: suffix)
  change foldMac (aesStep key) zero prefixBlocks = prefixTag at prefixEnds
  rw [foldMac_append, prefixEnds]
  simp only [foldMac, List.foldl_cons]
  change foldMac (aesStep key)
      (Cryptopals.AES128.encrypt key
        (xorBlock (xorBlock prefixTag originalFirst) prefixTag)) suffix =
    foldMac (aesStep key)
      (Cryptopals.AES128.encrypt key (xorBlock originalFirst zero)) suffix
  rw [xorBlock_comm prefixTag originalFirst, xorBlock_twice, zeroNeutral]

end Cryptopals.CBCMACForgery
