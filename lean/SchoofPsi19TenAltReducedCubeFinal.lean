import SchoofPsi19TenAltReducedCubeStage0
import SchoofPsi19TenAltReducedCubeStage1
import SchoofPsi19TenAltReducedCubeStage2
import SchoofPsi19TenAltReducedCubeStage3
import SchoofPsi19TenAltReducedCubeStage4
import SchoofPsi19TenAltReducedCubeStage5
import SchoofPsi19TenAltReducedCubeStage6
import SchoofPsi19TenAltReducedCubeStage7
import SchoofPsi19TenAltReducedCubeStage8
import SchoofPsi19TenAltReducedCubeStage9
import SchoofPsi19TenAltReducedCubeStage10
import SchoofPsi19TenAltReducedCubeStage11
import SchoofPsi19TenAltReducedCubeStage12
import SchoofPsi19TenAltReducedCubeStage13
import SchoofPsi19TenAltReducedCubeStage14
import SchoofPsi19TenAltReducedCubeStage15
import SchoofPsi19TenAltReducedCubeStage16
import SchoofPsi19TenAltReducedCubeStage17
import SchoofPsi19TenAltReducedCubeStage18
import SchoofPsi19TenAltReducedCubeStage19
import SchoofPsi19TenAltReducedCubeStage20
import SchoofPsi19TenAltReducedCubeStage21
import SchoofPsi19TenAltReducedCubeStage22
import SchoofPsi19TenAltReducedCubeStage23
import SchoofPsi19TenAltReducedCubeStage24
import SchoofPsi19TenAltReducedCubeStage25
import SchoofPsi19TenAltReducedCubeStage26
import SchoofPsi19TenAltReducedCubeStage27
import SchoofPsi19TenAltReducedCubeStage28
import SchoofPsi19TenAltReducedCubeStage29
import SchoofPsi19TenAltReducedCubeStage30

namespace Cryptopals.SchoofPsi19TenAltReducedCubeFinal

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

theorem checked : denote eCube = denote Cryptopals.SchoofPsi17EightXData.psi8Sq * denote Cryptopals.SchoofPsi13ClassicalData.psi8 := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 91
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltReducedCubeStage30.coeff_90
  ·
    have a := degree eCube 91 (by decide) (by decide)
    have b := degree Cryptopals.SchoofPsi17EightXData.psi8Sq 61
      (by decide) (by decide)
    have c := degree Cryptopals.SchoofPsi13ClassicalData.psi8 31
      (by decide) (by decide)
    have mulBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi17EightXData.psi8Sq)
      (q := denote Cryptopals.SchoofPsi13ClassicalData.psi8)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]

end Cryptopals.SchoofPsi19TenAltReducedCubeFinal
