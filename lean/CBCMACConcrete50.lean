import CBCMACFull
import Solution1_3

namespace Cryptopals.CBCMACJavaScript
open Cryptopals.CBC Cryptopals.CBCMACForgery

def key50 : Block := Cryptopals.AES128.fromHex "59454c4c4f57205355424d4152494e45"
def originalFirst : Block := Cryptopals.AES128.fromHex "616c65727428274d5a412077686f2077"
def originalLast : Block := Cryptopals.AES128.fromHex "617320746861743f27293b0a04040404"
def prefixFirst : Block := Cryptopals.AES128.fromHex "616c657274282741796f2c2074686520"
def prefixLast : Block := Cryptopals.AES128.fromHex "5775206973206261636b2127293b2f2f"
def publishedTag : Block := Cryptopals.AES128.fromHex "296b8d7cb78a243dda4d0a61d33bbdd1"
def prefixTag : Block := Cryptopals.AES128.fromHex "8ae415cc82ff5144cc9e45e8143f9062"
def bridge : Block := xorBlock prefixTag originalFirst

theorem original_source_bytes :
    originalFirst.toList ++ originalLast.toList =
      Cryptopals.SingleByteXor.ascii "alert('MZA who was that?');\n" ++
        [4, 4, 4, 4] := by decide +kernel
theorem visible_prefix_bytes :
    prefixFirst.toList ++ prefixLast.toList =
      Cryptopals.SingleByteXor.ascii "alert('Ayo, the Wu is back!');//" := by
  decide +kernel
theorem official_tag :
    aesMac key50 zeroIV [originalFirst, originalLast] = publishedTag := by
  decide +kernel
theorem chosen_prefix_tag :
    aesMac key50 zeroIV [prefixFirst, prefixLast] = prefixTag := by
  decide +kernel
theorem bridge_bytes :
    bridge = Cryptopals.AES128.fromHex "eb8870bef6d7760996df659f7c50b015" := by
  decide +kernel
theorem forged_tag :
    aesMac key50 zeroIV [prefixFirst, prefixLast, bridge, originalLast] =
      publishedTag := by
  have collision := chosen_prefix_collision key50 zeroIV prefixTag originalFirst
    [prefixFirst, prefixLast] [originalLast] chosen_prefix_tag
    (xor_zero_iv originalFirst)
  simpa [bridge] using collision.trans official_tag

end Cryptopals.CBCMACJavaScript
