import CompressionHeaderLiteral15
import CompressionHeaderLiteral16
import CompressionHeaderLiteral17
import CompressionHeaderLiteral18
import CompressionHeaderLiteral19
import CompressionHeaderLiteral20
import CompressionHeaderLiteral21
import CompressionHeaderLiteral22
import CompressionHeaderLiteral23
import CompressionHeaderLiteral24
import CompressionHeaderLiteral25
import CompressionHeaderLiteral26
import CompressionHeaderLiteral27
import CompressionHeaderLiteral28
import CompressionHeaderLiteral29
import CompressionHeaderLiteral30
import CompressionHeaderLiteral31
import CompressionHeaderLiteral32
import CompressionHeaderLiteral33
import CompressionHeaderLiteral34
import CompressionHeaderLiteral35
import CompressionHeaderLiteral36
import CompressionHeaderLiteral37
import CompressionHeaderLiteral38
import CompressionHeaderLiteral39
import CompressionHeaderLiteral40
import CompressionHeaderLiteral41
import CompressionHeaderLiteral42
import CompressionHeaderLiteral43
import CompressionHeaderLiteral44
import CompressionHeaderLiteral45
import CompressionHeaderLiteral46
import CompressionHeaderLiteral47
import CompressionHeaderLiteral48
import CompressionHeaderLiteral49
import CompressionHeaderLiteral50
import CompressionHeaderLiteral51
import CompressionHeaderLiteral52
import CompressionHeaderLiteral53
import CompressionHeaderLiteral54
import CompressionHeaderLiteral55
import CompressionHeaderLiteral56
import CompressionHeaderLiteral57
import CompressionHeaderLiteral58
import CompressionHeaderLiteral59
import CompressionHeaderLiteral60
import CompressionHeaderLiteral61
import CompressionHeaderLiteral62
import CompressionHeaderLiteral63
import CompressionHeaderLiteral64
import CompressionHeaderLiteral65
import CompressionHeaderLiteral66

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionHeaderFormula

theorem exact_header (length : Nat) (lower : 15 ≤ length) (upper : length ≤ 66) :
    (LZSS.compress (CompressionSuffixLayout.headerFor length)).length =
      if length % 10 = 1 then 224 else 228 := by
  have cases : length = 15 ∨ length = 16 ∨ length = 17 ∨ length = 18 ∨ length = 19 ∨ length = 20 ∨ length = 21 ∨ length = 22 ∨ length = 23 ∨ length = 24 ∨ length = 25 ∨ length = 26 ∨ length = 27 ∨ length = 28 ∨ length = 29 ∨ length = 30 ∨ length = 31 ∨ length = 32 ∨ length = 33 ∨ length = 34 ∨ length = 35 ∨ length = 36 ∨ length = 37 ∨ length = 38 ∨ length = 39 ∨ length = 40 ∨ length = 41 ∨ length = 42 ∨ length = 43 ∨ length = 44 ∨ length = 45 ∨ length = 46 ∨ length = 47 ∨ length = 48 ∨ length = 49 ∨ length = 50 ∨ length = 51 ∨ length = 52 ∨ length = 53 ∨ length = 54 ∨ length = 55 ∨ length = 56 ∨ length = 57 ∨ length = 58 ∨ length = 59 ∨ length = 60 ∨ length = 61 ∨ length = 62 ∨ length = 63 ∨ length = 64 ∨ length = 65 ∨ length = 66 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact CompressionHeaderLiteral15.exact_header
  · exact CompressionHeaderLiteral16.exact_header
  · exact CompressionHeaderLiteral17.exact_header
  · exact CompressionHeaderLiteral18.exact_header
  · exact CompressionHeaderLiteral19.exact_header
  · exact CompressionHeaderLiteral20.exact_header
  · exact CompressionHeaderLiteral21.exact_header
  · exact CompressionHeaderLiteral22.exact_header
  · exact CompressionHeaderLiteral23.exact_header
  · exact CompressionHeaderLiteral24.exact_header
  · exact CompressionHeaderLiteral25.exact_header
  · exact CompressionHeaderLiteral26.exact_header
  · exact CompressionHeaderLiteral27.exact_header
  · exact CompressionHeaderLiteral28.exact_header
  · exact CompressionHeaderLiteral29.exact_header
  · exact CompressionHeaderLiteral30.exact_header
  · exact CompressionHeaderLiteral31.exact_header
  · exact CompressionHeaderLiteral32.exact_header
  · exact CompressionHeaderLiteral33.exact_header
  · exact CompressionHeaderLiteral34.exact_header
  · exact CompressionHeaderLiteral35.exact_header
  · exact CompressionHeaderLiteral36.exact_header
  · exact CompressionHeaderLiteral37.exact_header
  · exact CompressionHeaderLiteral38.exact_header
  · exact CompressionHeaderLiteral39.exact_header
  · exact CompressionHeaderLiteral40.exact_header
  · exact CompressionHeaderLiteral41.exact_header
  · exact CompressionHeaderLiteral42.exact_header
  · exact CompressionHeaderLiteral43.exact_header
  · exact CompressionHeaderLiteral44.exact_header
  · exact CompressionHeaderLiteral45.exact_header
  · exact CompressionHeaderLiteral46.exact_header
  · exact CompressionHeaderLiteral47.exact_header
  · exact CompressionHeaderLiteral48.exact_header
  · exact CompressionHeaderLiteral49.exact_header
  · exact CompressionHeaderLiteral50.exact_header
  · exact CompressionHeaderLiteral51.exact_header
  · exact CompressionHeaderLiteral52.exact_header
  · exact CompressionHeaderLiteral53.exact_header
  · exact CompressionHeaderLiteral54.exact_header
  · exact CompressionHeaderLiteral55.exact_header
  · exact CompressionHeaderLiteral56.exact_header
  · exact CompressionHeaderLiteral57.exact_header
  · exact CompressionHeaderLiteral58.exact_header
  · exact CompressionHeaderLiteral59.exact_header
  · exact CompressionHeaderLiteral60.exact_header
  · exact CompressionHeaderLiteral61.exact_header
  · exact CompressionHeaderLiteral62.exact_header
  · exact CompressionHeaderLiteral63.exact_header
  · exact CompressionHeaderLiteral64.exact_header
  · exact CompressionHeaderLiteral65.exact_header
  · exact CompressionHeaderLiteral66.exact_header

end Cryptopals.CompressionHeaderFormula
