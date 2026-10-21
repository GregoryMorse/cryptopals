import SchoofPsi19TenAltReducedSlopeStage0
import SchoofPsi19TenAltReducedSlopeStage1
import SchoofPsi19TenAltReducedSlopeStage2
import SchoofPsi19TenAltReducedSlopeStage3
import SchoofPsi19TenAltReducedSlopeStage4
import SchoofPsi19TenAltReducedSlopeStage5
import SchoofPsi19TenAltReducedSlopeStage6
import SchoofPsi19TenAltReducedSlopeStage7
import SchoofPsi19TenAltReducedSlopeStage8
import SchoofPsi19TenAltReducedSlopeStage9
import SchoofPsi19TenAltReducedSlopeStage10
import SchoofPsi19TenAltReducedSlopeStage11
import SchoofPsi19TenAltReducedSlopeStage12
import SchoofPsi19TenAltReducedSlopeStage13
import SchoofPsi19TenAltReducedSlopeStage14
import SchoofPsi19TenAltReducedSlopeStage15
import SchoofPsi19TenAltReducedSlopeStage16
import SchoofPsi19TenAltReducedSlopeStage17
import SchoofPsi19TenAltReducedSlopeStage18
import SchoofPsi19TenAltReducedSlopeStage19
import SchoofPsi19TenAltReducedSlopeStage20
import SchoofPsi19TenAltReducedSlopeStage21
import SchoofPsi19TenAltReducedSlopeStage22
import SchoofPsi19TenAltReducedSlopeStage23
import SchoofPsi19TenAltReducedSlopeStage24
import SchoofPsi19TenAltReducedSlopeStage25
import SchoofPsi19TenAltReducedSlopeStage26
import SchoofPsi19TenAltReducedSlopeStage27
import SchoofPsi19TenAltReducedSlopeStage28
import SchoofPsi19TenAltReducedSlopeStage29
import SchoofPsi19TenAltReducedSlopeStage30
import SchoofPsi19TenAltReducedSlopeStage31
import SchoofPsi19TenAltReducedSlopeStage32
import SchoofPsi19TenAltReducedCubeFinal

namespace Cryptopals.SchoofPsi19TenAltReducedSlopeFinal

open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private theorem degree (coefficients : List ℤ) (n : ℕ)
    (positive : 0 < coefficients.length)
    (length : coefficients.length = n) :
    (denote coefficients).natDegree < n := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field coefficients)
      (by simp only [castCoefficients_length]; omega)
  simp only [castCoefficients_length] at h
  change (denote coefficients).natDegree < coefficients.length at h
  rw [length] at h
  exact h

theorem checked : denote Cryptopals.SchoofPsi17EightYData.sourceY8 - denote Cryptopals.SchoofPsi13ScalarData.two.y.constant * denote eCube = denote Cryptopals.SchoofPsi11SixData.coefficients * denote slopeFactor := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 97
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage30.coeff_90
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage30.coeff_91
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage30.coeff_92
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage31.coeff_93
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage31.coeff_94
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage31.coeff_95
    · exact Cryptopals.SchoofPsi19TenAltReducedSlopeStage32.coeff_96
  ·
    have a := degree Cryptopals.SchoofPsi17EightYData.sourceY8 97
      (by decide) (by decide)
    have b := degree Cryptopals.SchoofPsi13ScalarData.two.y.constant 7
      (by decide) (by decide)
    have c := degree eCube 91 (by decide) (by decide)
    have d := degree Cryptopals.SchoofPsi11SixData.coefficients 17
      (by decide) (by decide)
    have e := degree slopeFactor 81 (by decide) (by decide)
    have leftMul := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi13ScalarData.two.y.constant)
      (q := denote eCube)
    have leftSub := Polynomial.natDegree_sub_le
      (denote Cryptopals.SchoofPsi17EightYData.sourceY8)
      (denote Cryptopals.SchoofPsi13ScalarData.two.y.constant *
        denote eCube)
    have rightMul := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi11SixData.coefficients)
      (q := denote slopeFactor)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]

end Cryptopals.SchoofPsi19TenAltReducedSlopeFinal
