import RC4L2Z16
import RC4L2Z32
import RC4L2Bridge
import RC4L2VarianceBridge
import RC4L2Numeric
import RC4ScoreMomentReference
import RC4ScoreMomentTotal
import RC4ScoreMomentTotalTail

set_option maxRecDepth 4096

/-! Certified score margins for the published empirical RC4 count table.
These are properties of the reference table, not yet of the true uniform-key
RC4 distribution. -/
namespace Cryptopals.RC4L2Concrete

open Cryptopals.RC4L2Core Cryptopals.RC4L2Bridge
open Cryptopals.RC4L2VarianceBridge Cryptopals.RC4L2Math
open Cryptopals.RC4ReferenceCounts Cryptopals.RC4ReferenceCountCaps
open Cryptopals.RC4ReferenceRobustMoment Cryptopals.RC4ScoreMoment
open Cryptopals.RC4ScoreMomentReference Cryptopals.RC4ScoreMomentTotalTail

noncomputable section

abbrev Byte := Fin 256

theorem z16_reference_first_l2_transfer (rival : Fin 255) :
    mean q16 (normalizedWeights 0 rival) ≤
      -(1/2 : ℝ)^22-2*radius 0 - 1/(2 : ℝ)^25 := by
  have h := reference_mean_le_l2 z16Count (Fin.succ rival)
    142334119071 sampleCount
    (fun value => lt_of_lt_of_le (by norm_num : 0 < 137266888856)
      (z16_min_count value))
    (fun value => by exact_mod_cast z16_max_count value)
    z16Count_total (by norm_num [sampleCount])
  have lower : (44990980378586695168 : ℝ) ≤ xorL2 z16Count (Fin.succ rival) := by
    exact_mod_cast (RC4L2Z16.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).1
  have quotient :
      -(xorL2 z16Count (Fin.succ rival) : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) ≤
      -(44990980378586695168 : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) :=
    div_le_div_of_nonneg_right (neg_le_neg lower)
      (by norm_num [sampleCount])
  have numeric :
      -(44990980378586695168 : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 ≤
      -(1/2 : ℝ)^22-2*radius 0 - 1/(2 : ℝ)^25 := by
    convert RC4L2Numeric.z16_first_l2_transfer using 1; norm_num [radius]
  have h' : mean q16 (normalizedWeights 0 rival) ≤
      -(xorL2 z16Count (Fin.succ rival) : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 := by
    simpa only [mean, q16, normalizedWeights, weights, counts, ite_true] using h
  exact h'.trans ((add_le_add_left quotient _).trans numeric)

theorem z16_reference_first (rival : Fin 255) :
    mean q16 (normalizedWeights 0 rival) ≤
      -(1/2 : ℝ)^22-2*radius 0 := by
  linarith [z16_reference_first_l2_transfer rival]

theorem z32_reference_first_l2_transfer (rival : Fin 255) :
    mean q32 (normalizedWeights 1 rival) ≤
      -(1/2 : ℝ)^22-2*radius 1 - 1/(2 : ℝ)^25 := by
  have h := reference_mean_le_l2 z32Count (Fin.succ rival)
    140732139806 sampleCount
    (fun value => lt_of_lt_of_le (by norm_num : 0 < 137301272674)
      (z32_min_count value))
    (fun value => by exact_mod_cast z32_max_count value)
    z32Count_total (by norm_num [sampleCount])
  have lower : (20718643139874144592 : ℝ) ≤ xorL2 z32Count (Fin.succ rival) := by
    exact_mod_cast (RC4L2Z32.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).1
  have quotient :
      -(xorL2 z32Count (Fin.succ rival) : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) ≤
      -(20718643139874144592 : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) :=
    div_le_div_of_nonneg_right (neg_le_neg lower)
      (by norm_num [sampleCount])
  have numeric :
      -(20718643139874144592 : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 ≤
      -(1/2 : ℝ)^22-2*radius 1 - 1/(2 : ℝ)^25 := by
    convert RC4L2Numeric.z32_first_l2_transfer using 1; norm_num [radius]
  have h' : mean q32 (normalizedWeights 1 rival) ≤
      -(xorL2 z32Count (Fin.succ rival) : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 := by
    simpa only [mean, q32, normalizedWeights, weights, counts,
      show (1 : Fin 2) ≠ 0 by decide, ite_false] using h
  exact h'.trans ((add_le_add_left quotient _).trans numeric)

theorem z32_reference_first (rival : Fin 255) :
    mean q32 (normalizedWeights 1 rival) ≤
      -(1/2 : ℝ)^22-2*radius 1 := by
  linarith [z32_reference_first_l2_transfer rival]

theorem z16_reference_second_l2_transfer (rival : Fin 255) :
    mean q16 (fun value => (normalizedWeights 0 rival value)^2) ≤
      varianceCap 0-2*radius 0 - 1/(2 : ℝ)^27 := by
  have h := reference_second_le_l2 z16Count (Fin.succ rival)
    137266888856 142334119071 sampleCount
    (by norm_num)
    (by norm_num)
    (fun value => by exact_mod_cast z16_min_count value)
    (fun value => by exact_mod_cast z16_max_count value)
    z16Count_total (by norm_num [sampleCount])
  have upper : (xorL2 z16Count (Fin.succ rival) : ℝ) ≤
      61166639626169114388 := by
    exact_mod_cast (RC4L2Z16.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).2
  have quotient :
      (shapeCap 137266888856 142334119071)^2*
        (xorL2 z16Count (Fin.succ rival) : ℝ)/
          (137266888856*(sampleCount : ℝ)) ≤
      (shapeCap 137266888856 142334119071)^2*
        61166639626169114388/
          (137266888856*(sampleCount : ℝ)) := by
    exact div_le_div_of_nonneg_right
      (mul_le_mul_of_nonneg_left upper (sq_nonneg _))
      (by norm_num [sampleCount])
  have numeric :
      (shapeCap 137266888856 142334119071)^2*
        61166639626169114388/(137266888856*(sampleCount : ℝ)) +
        2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤
      varianceCap 0-2*radius 0 - 1/(2 : ℝ)^27 := by
    convert RC4L2Numeric.z16_second_l2_transfer using 1; norm_num [varianceCap, radius]
  have h' : mean q16 (fun value => (normalizedWeights 0 rival value)^2) ≤
      (shapeCap 137266888856 142334119071)^2*
        (xorL2 z16Count (Fin.succ rival) : ℝ)/
          (137266888856*(sampleCount : ℝ)) +
        2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 := by
    simpa only [mean, q16, normalizedWeights, weights, counts, ite_true] using h
  linarith [h', quotient, numeric]

theorem z16_reference_second (rival : Fin 255) :
    mean q16 (fun value => (normalizedWeights 0 rival value)^2) ≤
      varianceCap 0-2*radius 0 := by
  linarith [z16_reference_second_l2_transfer rival]

theorem z32_reference_second_l2_transfer (rival : Fin 255) :
    mean q32 (fun value => (normalizedWeights 1 rival value)^2) ≤
      varianceCap 1-2*radius 1 - 1/(2 : ℝ)^27 := by
  have h := reference_second_le_l2 z32Count (Fin.succ rival)
    137301272674 140732139806 sampleCount
    (by norm_num)
    (by norm_num)
    (fun value => by exact_mod_cast z32_min_count value)
    (fun value => by exact_mod_cast z32_max_count value)
    z32Count_total (by norm_num [sampleCount])
  have upper : (xorL2 z32Count (Fin.succ rival) : ℝ) ≤
      31596286126408175960 := by
    exact_mod_cast (RC4L2Z32.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).2
  have quotient :
      (shapeCap 137301272674 140732139806)^2*
        (xorL2 z32Count (Fin.succ rival) : ℝ)/
          (137301272674*(sampleCount : ℝ)) ≤
      (shapeCap 137301272674 140732139806)^2*
        31596286126408175960/
          (137301272674*(sampleCount : ℝ)) := by
    exact div_le_div_of_nonneg_right
      (mul_le_mul_of_nonneg_left upper (sq_nonneg _))
      (by norm_num [sampleCount])
  have numeric :
      (shapeCap 137301272674 140732139806)^2*
        31596286126408175960/(137301272674*(sampleCount : ℝ)) +
        2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 ≤
      varianceCap 1-2*radius 1 - 1/(2 : ℝ)^27 := by
    convert RC4L2Numeric.z32_second_l2_transfer using 1; norm_num [varianceCap, radius]
  have h' : mean q32 (fun value => (normalizedWeights 1 rival value)^2) ≤
      (shapeCap 137301272674 140732139806)^2*
        (xorL2 z32Count (Fin.succ rival) : ℝ)/
          (137301272674*(sampleCount : ℝ)) +
        2/(2 : ℝ)^64 + 1/(2 : ℝ)^128 := by
    simpa only [mean, q32, normalizedWeights, weights, counts,
      show (1 : Fin 2) ≠ 0 by decide, ite_false] using h
  linarith [h', quotient, numeric]

theorem z32_reference_second (rival : Fin 255) :
    mean q32 (fun value => (normalizedWeights 1 rival value)^2) ≤
      varianceCap 1-2*radius 1 := by
  linarith [z32_reference_second_l2_transfer rival]

theorem empirical_reference_interior :
    RC4ScoreMomentTotal.Interior RC4ScoreMomentAttack.referenceLaw
      normalizedWeights := by
  constructor
  · intro position rival
    fin_cases position
    · exact z16_reference_first rival
    · exact z32_reference_first rival
  · intro position rival
    fin_cases position
    · exact z16_reference_second rival
    · exact z32_reference_second rival

end
end Cryptopals.RC4L2Concrete
