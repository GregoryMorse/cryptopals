import SchoofPsi17NineRSevenCoeffStage0
import SchoofPsi17NineRSevenCoeffStage1
import SchoofPsi17NineRSevenCoeffStage2
import SchoofPsi17NineRSevenCoeffStage3
import SchoofPsi17NineRSevenCoeffStage4
import SchoofPsi17NineRSevenCoeffStage5
import SchoofPsi17NineRSevenCoeffStage6
import SchoofPsi17NineRSevenCoeffStage7
import SchoofPsi17NineRSevenCoeffStage8
import SchoofPsi17NineRSevenCoeffStage9
import SchoofPsi17NineRSevenCoeffStage10
import SchoofPsi17NineRSevenCoeffStage11
import SchoofPsi17NineRSevenCoeffStage12
import SchoofPsi17NineRSevenCoeffStage13
import SchoofPsi17NineRSevenCoeffStage14
import SchoofPsi17NineRSevenCoeffStage15
import SchoofPsi17NineRSevenCoeffStage16
import SchoofPsi17NineRSevenCoeffStage17
import SchoofPsi17NineRSevenCoeffStage18
import SchoofPsi17NineRSevenCoeffStage19
import SchoofPsi17NineRSevenCoeffStage20
import SchoofPsi17NineRSevenCoeffStage21
import SchoofPsi17NineRSevenCoeffStage22
import SchoofPsi17NineRSevenCoeffStage23
import SchoofPsi17NineRSevenCoeffStage24
import SchoofPsi17NineRSevenCoeffStage25
import SchoofPsi17NineRSevenCoeffStage26
import SchoofPsi17NineRSevenCoeffStage27
import SchoofPsi17NineRSevenCoeffStage28
import SchoofPsi17NineRSevenCoeffStage29
import SchoofPsi17NineRSevenCoeffStage30
import SchoofPsi17NineRSevenCoeffStage31
import SchoofPsi17NineRSevenCoeffStage32

namespace Cryptopals.SchoofPsi17NineRSevenFinal

open Cryptopals.SchoofPsi17NineRData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : Nat := 233970423115425145524320034830162017933

theorem target_natDegree_lt : sevenTarget.natDegree < 97 := by
  have h7 := fromCoefficients_natDegree_lt_length
    (castCoefficients field
      Cryptopals.SchoofPsi7PublishedData.coefficients) (by decide)
  have hq := fromCoefficients_natDegree_lt_length
    (castCoefficients field quotient) (by decide)
  simp only [castCoefficients_length] at h7 hq
  have l7 : Cryptopals.SchoofPsi7PublishedData.coefficients.length = 25 := by decide
  have lq : quotient.length = 73 := by decide
  rw [l7] at h7
  rw [lq] at hq
  change (denote Cryptopals.SchoofPsi7PublishedData.coefficients).natDegree < 25 at h7
  change (denote quotient).natDegree < 73 at hq
  have hm := Polynomial.natDegree_mul_le
    (p := denote Cryptopals.SchoofPsi7PublishedData.coefficients)
    (q := denote quotient)
  unfold sevenTarget
  omega

theorem product_natDegree_lt : (denote sevenProduct).natDegree < 97 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field sevenProduct) (by decide)
  simp only [castCoefficients_length] at h
  have len : sevenProduct.length = 97 := by decide
  rw [len] at h
  exact h

theorem checked : sevenTarget = denote sevenProduct := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 97
  · interval_cases n
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage0.coeff_0
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage0.coeff_1
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage0.coeff_2
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage1.coeff_3
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage1.coeff_4
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage1.coeff_5
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage2.coeff_6
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage2.coeff_7
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage2.coeff_8
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage3.coeff_9
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage3.coeff_10
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage3.coeff_11
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage4.coeff_12
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage4.coeff_13
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage4.coeff_14
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage5.coeff_15
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage5.coeff_16
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage5.coeff_17
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage6.coeff_18
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage6.coeff_19
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage6.coeff_20
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage7.coeff_21
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage7.coeff_22
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage7.coeff_23
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage8.coeff_24
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage8.coeff_25
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage8.coeff_26
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage9.coeff_27
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage9.coeff_28
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage9.coeff_29
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage10.coeff_30
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage10.coeff_31
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage10.coeff_32
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage11.coeff_33
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage11.coeff_34
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage11.coeff_35
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage12.coeff_36
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage12.coeff_37
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage12.coeff_38
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage13.coeff_39
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage13.coeff_40
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage13.coeff_41
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage14.coeff_42
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage14.coeff_43
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage14.coeff_44
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage15.coeff_45
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage15.coeff_46
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage15.coeff_47
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage16.coeff_48
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage16.coeff_49
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage16.coeff_50
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage17.coeff_51
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage17.coeff_52
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage17.coeff_53
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage18.coeff_54
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage18.coeff_55
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage18.coeff_56
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage19.coeff_57
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage19.coeff_58
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage19.coeff_59
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage20.coeff_60
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage20.coeff_61
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage20.coeff_62
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage21.coeff_63
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage21.coeff_64
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage21.coeff_65
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage22.coeff_66
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage22.coeff_67
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage22.coeff_68
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage23.coeff_69
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage23.coeff_70
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage23.coeff_71
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage24.coeff_72
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage24.coeff_73
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage24.coeff_74
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage25.coeff_75
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage25.coeff_76
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage25.coeff_77
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage26.coeff_78
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage26.coeff_79
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage26.coeff_80
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage27.coeff_81
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage27.coeff_82
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage27.coeff_83
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage28.coeff_84
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage28.coeff_85
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage28.coeff_86
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage29.coeff_87
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage29.coeff_88
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage29.coeff_89
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage30.coeff_90
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage30.coeff_91
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage30.coeff_92
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage31.coeff_93
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage31.coeff_94
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage31.coeff_95
    · exact Cryptopals.SchoofPsi17NineRSevenCoeffStage32.coeff_96
  · have outside : 97 ≤ n := by omega
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := target_natDegree_lt; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := product_natDegree_lt; omega)]

end Cryptopals.SchoofPsi17NineRSevenFinal
