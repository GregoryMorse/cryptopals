import CompressionSuffixAdmission01
import CompressionSuffixAdmission02
import CompressionSuffixAdmission03
import CompressionSuffixAdmission04
import CompressionSuffixAdmission05
import CompressionSuffixAdmission06
import CompressionSuffixAdmission07
import CompressionSuffixAdmission08
import CompressionSuffixAdmission09
import CompressionSuffixAdmission10
import CompressionSuffixAdmission11
import CompressionSuffixAdmission12
import CompressionSuffixAdmission13
import CompressionSuffixAdmission14
import CompressionSuffixAdmission15
import CompressionSuffixAdmission16
import CompressionSuffixAdmission17
import CompressionSuffixAdmission18
import CompressionSuffixAdmission19
import CompressionSuffixAdmission20
import CompressionSuffixAdmission21
import CompressionSuffixAdmission22
import CompressionSuffixAdmission23
import CompressionSuffixAdmission24
import CompressionSuffixAdmission25
import CompressionSuffixAdmission26
import CompressionSuffixAdmission27
import CompressionSuffixAdmission28
import CompressionSuffixAdmission29
import CompressionSuffixAdmission30
import CompressionSuffixAdmission31
import CompressionSuffixAdmission32
import CompressionSuffixAdmission33
import CompressionSuffixAdmission34
import CompressionSuffixAdmission35
import CompressionSuffixAdmission36
import CompressionSuffixAdmission37
import CompressionSuffixAdmission38
import CompressionSuffixAdmission39
import CompressionSuffixAdmission40
import CompressionSuffixAdmission41
import CompressionSuffixAdmission42
import CompressionSuffixAdmission43
import CompressionSuffixAdmission44

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionSuffixAdmissionAll

theorem exact_all (depth : Nat) (lower : 1 ≤ depth) (upper : depth ≤ 44)
    (alignment : Nat) (within : alignment < 65) :
    CompressionConcreteSuffix.checkCell depth alignment = true := by
  have cases : depth = 1 ∨ depth = 2 ∨ depth = 3 ∨ depth = 4 ∨ depth = 5 ∨ depth = 6 ∨ depth = 7 ∨ depth = 8 ∨ depth = 9 ∨ depth = 10 ∨ depth = 11 ∨ depth = 12 ∨ depth = 13 ∨ depth = 14 ∨ depth = 15 ∨ depth = 16 ∨ depth = 17 ∨ depth = 18 ∨ depth = 19 ∨ depth = 20 ∨ depth = 21 ∨ depth = 22 ∨ depth = 23 ∨ depth = 24 ∨ depth = 25 ∨ depth = 26 ∨ depth = 27 ∨ depth = 28 ∨ depth = 29 ∨ depth = 30 ∨ depth = 31 ∨ depth = 32 ∨ depth = 33 ∨ depth = 34 ∨ depth = 35 ∨ depth = 36 ∨ depth = 37 ∨ depth = 38 ∨ depth = 39 ∨ depth = 40 ∨ depth = 41 ∨ depth = 42 ∨ depth = 43 ∨ depth = 44 := by omega
  rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact CompressionSuffixAdmission01.exact_stage alignment within
  · exact CompressionSuffixAdmission02.exact_stage alignment within
  · exact CompressionSuffixAdmission03.exact_stage alignment within
  · exact CompressionSuffixAdmission04.exact_stage alignment within
  · exact CompressionSuffixAdmission05.exact_stage alignment within
  · exact CompressionSuffixAdmission06.exact_stage alignment within
  · exact CompressionSuffixAdmission07.exact_stage alignment within
  · exact CompressionSuffixAdmission08.exact_stage alignment within
  · exact CompressionSuffixAdmission09.exact_stage alignment within
  · exact CompressionSuffixAdmission10.exact_stage alignment within
  · exact CompressionSuffixAdmission11.exact_stage alignment within
  · exact CompressionSuffixAdmission12.exact_stage alignment within
  · exact CompressionSuffixAdmission13.exact_stage alignment within
  · exact CompressionSuffixAdmission14.exact_stage alignment within
  · exact CompressionSuffixAdmission15.exact_stage alignment within
  · exact CompressionSuffixAdmission16.exact_stage alignment within
  · exact CompressionSuffixAdmission17.exact_stage alignment within
  · exact CompressionSuffixAdmission18.exact_stage alignment within
  · exact CompressionSuffixAdmission19.exact_stage alignment within
  · exact CompressionSuffixAdmission20.exact_stage alignment within
  · exact CompressionSuffixAdmission21.exact_stage alignment within
  · exact CompressionSuffixAdmission22.exact_stage alignment within
  · exact CompressionSuffixAdmission23.exact_stage alignment within
  · exact CompressionSuffixAdmission24.exact_stage alignment within
  · exact CompressionSuffixAdmission25.exact_stage alignment within
  · exact CompressionSuffixAdmission26.exact_stage alignment within
  · exact CompressionSuffixAdmission27.exact_stage alignment within
  · exact CompressionSuffixAdmission28.exact_stage alignment within
  · exact CompressionSuffixAdmission29.exact_stage alignment within
  · exact CompressionSuffixAdmission30.exact_stage alignment within
  · exact CompressionSuffixAdmission31.exact_stage alignment within
  · exact CompressionSuffixAdmission32.exact_stage alignment within
  · exact CompressionSuffixAdmission33.exact_stage alignment within
  · exact CompressionSuffixAdmission34.exact_stage alignment within
  · exact CompressionSuffixAdmission35.exact_stage alignment within
  · exact CompressionSuffixAdmission36.exact_stage alignment within
  · exact CompressionSuffixAdmission37.exact_stage alignment within
  · exact CompressionSuffixAdmission38.exact_stage alignment within
  · exact CompressionSuffixAdmission39.exact_stage alignment within
  · exact CompressionSuffixAdmission40.exact_stage alignment within
  · exact CompressionSuffixAdmission41.exact_stage alignment within
  · exact CompressionSuffixAdmission42.exact_stage alignment within
  · exact CompressionSuffixAdmission43.exact_stage alignment within
  · exact CompressionSuffixAdmission44.exact_stage alignment within

end Cryptopals.CompressionSuffixAdmissionAll
