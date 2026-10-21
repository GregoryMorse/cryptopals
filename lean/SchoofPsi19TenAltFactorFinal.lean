import SchoofPsi19TenAltFactorInnerStage0
import SchoofPsi19TenAltFactorInnerStage1
import SchoofPsi19TenAltFactorInnerStage2
import SchoofPsi19TenAltFactorInnerStage3
import SchoofPsi19TenAltFactorInnerStage4
import SchoofPsi19TenAltFactorInnerStage5
import SchoofPsi19TenAltFactorInnerStage6
import SchoofPsi19TenAltFactorInnerStage7
import SchoofPsi19TenAltFactorInnerStage8
import SchoofPsi19TenAltFactorInnerStage9
import SchoofPsi19TenAltFactorInnerStage10
import SchoofPsi19TenAltFactorInnerStage11
import SchoofPsi19TenAltFactorInnerStage12
import SchoofPsi19TenAltFactorOuterStage0
import SchoofPsi19TenAltFactorOuterStage1
import SchoofPsi19TenAltFactorOuterStage2
import SchoofPsi19TenAltFactorOuterStage3
import SchoofPsi19TenAltFactorOuterStage4
import SchoofPsi19TenAltFactorOuterStage5
import SchoofPsi19TenAltFactorOuterStage6
import SchoofPsi19TenAltFactorOuterStage7
import SchoofPsi19TenAltFactorOuterStage8
import SchoofPsi19TenAltFactorOuterStage9
import SchoofPsi19TenAltFactorOuterStage10
import SchoofPsi19TenAltFactorOuterStage11
import SchoofPsi19TenAltFactorOuterStage12
import SchoofPsi19TenAltFactorOuterStage13
import SchoofPsi19TenAltFactorOuterStage14
import SchoofPsi19TenAltFactorOuterStage15
import SchoofPsi19TenAltFactorOuterStage16
import SchoofPsi19TenAltFactorOuterStage17
import SchoofPsi19TenAltFactorOuterStage18
import SchoofPsi19TenAltFactorOuterStage19
import SchoofPsi19TenAltFactorOuterStage20
import SchoofPsi19TenAltFactorOuterStage21
import SchoofPsi19TenAltFactorOuterStage22
import SchoofPsi19TenAltFactorOuterStage23
import SchoofPsi19TenAltFactorOuterStage24
import SchoofPsi19TenAltFactorOuterStage25
import SchoofPsi19TenAltFactorOuterStage26
import SchoofPsi19TenAltFactorOuterStage27
import SchoofPsi19TenAltFactorOuterStage28
import SchoofPsi19TenAltFactorOuterStage29
import SchoofPsi19TenAltFactorOuterStage30
import SchoofPsi19TenAltFactorOuterStage31
import SchoofPsi19TenAltFactorOuterStage32
import SchoofPsi19TenAltFactorOuterStage33

namespace Cryptopals.SchoofPsi19TenAltFactorFinal

open Cryptopals.SchoofPsi19TenAltFactorData
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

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

theorem inner_checked :
    denote Cryptopals.SchoofPsi11ElevenData.psi6Square *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square =
        denote middle := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 39
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltFactorInnerStage12.coeff_38
  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := Polynomial.natDegree_mul_le
            (p := denote Cryptopals.SchoofPsi11ElevenData.psi6Square)
            (q := denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square)
          have a := degree Cryptopals.SchoofPsi11ElevenData.psi6Square
            33 (by decide) (by decide)
          have b := degree Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2Square
            7 (by decide) (by decide)
          omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := degree middle 39 (by decide) (by decide); omega)]

theorem outer_checked :
    denote middle *
      denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2 =
        denote Cryptopals.SchoofPsi19TenAltData.factor := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 102
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage30.coeff_90
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage30.coeff_91
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage30.coeff_92
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage31.coeff_93
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage31.coeff_94
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage31.coeff_95
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage32.coeff_96
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage32.coeff_97
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage32.coeff_98
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage33.coeff_99
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage33.coeff_100
    · exact Cryptopals.SchoofPsi19TenAltFactorOuterStage33.coeff_101
  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := Polynomial.natDegree_mul_le
            (p := denote middle)
            (q := denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2)
          have a := degree middle 39 (by decide) (by decide)
          have b := degree Cryptopals.SchoofPsi17EightXData.psi8SqPsi2
            64 (by decide) (by decide)
          omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := degree Cryptopals.SchoofPsi19TenAltData.factor 102
            (by decide) (by decide); omega)]

theorem factor_represents :
    denote Cryptopals.SchoofPsi19TenAltData.factor =
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (6 : ℤ) ^ 2 *
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).Ψ₂Sq ^ 2 *
      (shortCurve (-95051 : ZMod field) (11279326 : ZMod field)).ΨSq (8 : ℤ) := by
  rw [← outer_checked, ← inner_checked]
  rw [Cryptopals.SchoofPsi11ClassicalFinal.psi6_square_represents,
    Cryptopals.SchoofPsi7Published.psi2_square_represents,
    Cryptopals.SchoofPsi17NineSquareMeaning.psi8_sq_psi2_represents]
end Cryptopals.SchoofPsi19TenAltFactorFinal
