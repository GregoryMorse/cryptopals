import RC4L2Variance
import RC4ReferenceCounts

/-! Exact rational arithmetic margins for the published count table. -/
namespace Cryptopals.RC4L2Numeric

open Cryptopals.RC4L2Math Cryptopals.RC4ReferenceCounts

theorem z16_first :
    -(44990980378586695168 : ℝ)/(8*142334119071*(sampleCount : ℝ)) +
      1/(2 : ℝ)^64 ≤ -3/(2 : ℝ)^22 := by
  norm_num [sampleCount]

theorem z32_first :
    -(20718643139874144592 : ℝ)/(8*140732139806*(sampleCount : ℝ)) +
      1/(2 : ℝ)^64 ≤ -1/(2 : ℝ)^21 := by
  norm_num [sampleCount]

theorem z16_second :
    (shapeCap 137266888856 142334119071)^2*
      61166639626169114388/(137266888856*(sampleCount : ℝ)) +
      2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤ 7/(2 : ℝ)^21 := by
  norm_num [shapeCap, sampleCount]

theorem z32_second :
    (shapeCap 137301272674 140732139806)^2*
      31596286126408175960/(137301272674*(sampleCount : ℝ)) +
      2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤ 7/(2 : ℝ)^22 := by
  norm_num [shapeCap, sampleCount]

/-! Spare margins for transferring the empirical-table certificate to a
different byte law. The transfer theorem still needs an independently proved
distance bound for the actual uniform-key RC4 law. -/

theorem z16_first_l2_transfer :
    -(44990980378586695168 : ℝ)/(8*142334119071*(sampleCount : ℝ)) +
      1/(2 : ℝ)^64 ≤ -3/(2 : ℝ)^22 - 1/(2 : ℝ)^25 := by
  norm_num [sampleCount]

theorem z32_first_l2_transfer :
    -(20718643139874144592 : ℝ)/(8*140732139806*(sampleCount : ℝ)) +
      1/(2 : ℝ)^64 ≤ -1/(2 : ℝ)^21 - 1/(2 : ℝ)^25 := by
  norm_num [sampleCount]

theorem z16_second_l2_transfer :
    (shapeCap 137266888856 142334119071)^2*
      61166639626169114388/(137266888856*(sampleCount : ℝ)) +
      2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤
        7/(2 : ℝ)^21 - 1/(2 : ℝ)^27 := by
  norm_num [shapeCap, sampleCount]

theorem z32_second_l2_transfer :
    (shapeCap 137301272674 140732139806)^2*
      31596286126408175960/(137301272674*(sampleCount : ℝ)) +
      2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤
        7/(2 : ℝ)^22 - 1/(2 : ℝ)^27 := by
  norm_num [shapeCap, sampleCount]

end Cryptopals.RC4L2Numeric
