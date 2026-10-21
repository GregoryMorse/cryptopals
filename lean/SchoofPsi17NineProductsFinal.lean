import SchoofPsi17NineProductsCoeffStage0
import SchoofPsi17NineProductsCoeffStage1
import SchoofPsi17NineProductsCoeffStage2
import SchoofPsi17NineProductsCoeffStage3
import SchoofPsi17NineProductsCoeffStage4
import SchoofPsi17NineProductsCoeffStage5
import SchoofPsi17NineProductsCoeffStage6
import SchoofPsi17NineProductsCoeffStage7
import SchoofPsi17NineProductsCoeffStage8
import SchoofPsi17NineProductsCoeffStage9
import SchoofPsi17NineProductsCoeffStage10
import SchoofPsi17NineProductsCoeffStage11
import SchoofPsi17NineProductsCoeffStage12
import SchoofPsi17NineProductsCoeffStage13
import SchoofPsi17NineProductsCoeffStage14
import SchoofPsi17NineProductsCoeffStage15
import SchoofPsi17NineProductsCoeffStage16
import SchoofPsi17NineProductsCoeffStage17
import SchoofPsi17NineProductsCoeffStage18
import SchoofPsi17NineProductsCoeffStage19
import SchoofPsi17NineProductsCoeffStage20
import SchoofPsi17NineProductsCoeffStage21
import SchoofPsi17NineProductsCoeffStage22
import SchoofPsi17NineProductsCoeffStage23
import SchoofPsi17NineProductsCoeffStage24
import SchoofPsi17NineProductsCoeffStage25
import SchoofPsi17NineProductsCoeffStage26
import SchoofPsi17NineProductsCoeffStage27
import SchoofPsi17NineProductsCoeffStage28
import SchoofPsi17NineProductsCoeffStage29
import SchoofPsi17NineProductsCoeffStage30
import SchoofPsi17NineProductsCoeffStage31
import SchoofPsi17NineProductsCoeffStage32
import SchoofPsi17NineProductsCoeffStage33
import SchoofPsi17NineProductsCoeffStage34
import SchoofPsi17NineProductsCoeffStage35
import SchoofPsi17NineProductsCoeffStage36
import SchoofPsi17NineProductsCoeffStage37
import SchoofPsi17NineProductsCoeffStage38
import SchoofPsi17NineProductsCoeffStage39
import SchoofPsi17NineProductsCoeffStage40
import SchoofPsi17NineProductsCoeffStage41
import SchoofPsi17NineProductsCoeffStage42
import SchoofPsi17NineProductsCoeffStage43
import SchoofPsi17NineProductsCoeffStage44
import SchoofPsi17NineProductsCoeffStage45
import SchoofPsi17NineProductsCoeffStage46
import SchoofPsi17NineProductsCoeffStage47
import SchoofPsi17NineProductsCoeffStage48

namespace Cryptopals.SchoofPsi17NineProductsFinal

open Cryptopals.SchoofPsi17NineProductsData
open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofPsi17EightXData (psi8SqPsi2)
open Cryptopals.SchoofPsi17ClassicalData (nineSquare)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private abbrev field : Nat := 233970423115425145524320034830162017933

theorem qTarget_natDegree_lt : qTarget.natDegree < 145 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field quotient) (by decide)
  simp only [castCoefficients_length] at h
  have len : quotient.length = 73 := by decide
  rw [len] at h
  change (denote quotient).natDegree < 73 at h
  have hm := Polynomial.natDegree_mul_le
    (p := denote quotient) (q := denote quotient)
  unfold qTarget
  omega

theorem qSquare_natDegree_lt : (denote qSquare).natDegree < 145 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field qSquare) (by decide)
  simp only [castCoefficients_length] at h
  have len : qSquare.length = 145 := by decide
  rw [len] at h
  exact h

theorem factorTarget_natDegree_lt : factorTarget.natDegree < 144 := by
  have hs := fromCoefficients_natDegree_lt_length
    (castCoefficients field psi8SqPsi2) (by decide)
  have hn := fromCoefficients_natDegree_lt_length
    (castCoefficients field nineSquare) (by decide)
  simp only [castCoefficients_length] at hs hn
  have lens : psi8SqPsi2.length = 64 ∧ nineSquare.length = 81 := by decide
  rcases lens with ⟨ls, ln⟩
  rw [ls] at hs
  rw [ln] at hn
  change (denote psi8SqPsi2).natDegree < 64 at hs
  change (denote nineSquare).natDegree < 81 at hn
  have hm := Polynomial.natDegree_mul_le
    (p := denote psi8SqPsi2) (q := denote nineSquare)
  unfold factorTarget
  omega

theorem factorProduct_natDegree_lt : (denote factorProduct).natDegree < 144 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field factorProduct) (by decide)
  simp only [castCoefficients_length] at h
  have len : factorProduct.length = 144 := by decide
  rw [len] at h
  exact h

theorem q_product : qTarget = denote qSquare := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 145
  · interval_cases i
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.q_0
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.q_1
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.q_2
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.q_3
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.q_4
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.q_5
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.q_6
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.q_7
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.q_8
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.q_9
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.q_10
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.q_11
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.q_12
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.q_13
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.q_14
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.q_15
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.q_16
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.q_17
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.q_18
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.q_19
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.q_20
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.q_21
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.q_22
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.q_23
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.q_24
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.q_25
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.q_26
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.q_27
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.q_28
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.q_29
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.q_30
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.q_31
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.q_32
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.q_33
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.q_34
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.q_35
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.q_36
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.q_37
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.q_38
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.q_39
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.q_40
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.q_41
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.q_42
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.q_43
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.q_44
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.q_45
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.q_46
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.q_47
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.q_48
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.q_49
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.q_50
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.q_51
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.q_52
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.q_53
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.q_54
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.q_55
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.q_56
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.q_57
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.q_58
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.q_59
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.q_60
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.q_61
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.q_62
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.q_63
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.q_64
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.q_65
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.q_66
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.q_67
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.q_68
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.q_69
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.q_70
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.q_71
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.q_72
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.q_73
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.q_74
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.q_75
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.q_76
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.q_77
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.q_78
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.q_79
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.q_80
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.q_81
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.q_82
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.q_83
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.q_84
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.q_85
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.q_86
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.q_87
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.q_88
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.q_89
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.q_90
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.q_91
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.q_92
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.q_93
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.q_94
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.q_95
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.q_96
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.q_97
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.q_98
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.q_99
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.q_100
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.q_101
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.q_102
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.q_103
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.q_104
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.q_105
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.q_106
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.q_107
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.q_108
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.q_109
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.q_110
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.q_111
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.q_112
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.q_113
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.q_114
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.q_115
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.q_116
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.q_117
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.q_118
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.q_119
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.q_120
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.q_121
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.q_122
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.q_123
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.q_124
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.q_125
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.q_126
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.q_127
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.q_128
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.q_129
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.q_130
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.q_131
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.q_132
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.q_133
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.q_134
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.q_135
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.q_136
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.q_137
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.q_138
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.q_139
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.q_140
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.q_141
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.q_142
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.q_143
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage48.q_144
  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := qTarget_natDegree_lt; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := qSquare_natDegree_lt; omega)]

theorem factor_product : factorTarget = denote factorProduct := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 144
  · interval_cases i
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.factor_0
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.factor_1
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage0.factor_2
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.factor_3
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.factor_4
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage1.factor_5
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.factor_6
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.factor_7
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage2.factor_8
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.factor_9
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.factor_10
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage3.factor_11
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.factor_12
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.factor_13
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage4.factor_14
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.factor_15
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.factor_16
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage5.factor_17
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.factor_18
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.factor_19
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage6.factor_20
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.factor_21
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.factor_22
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage7.factor_23
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.factor_24
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.factor_25
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage8.factor_26
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.factor_27
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.factor_28
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage9.factor_29
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.factor_30
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.factor_31
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage10.factor_32
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.factor_33
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.factor_34
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage11.factor_35
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.factor_36
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.factor_37
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage12.factor_38
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.factor_39
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.factor_40
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage13.factor_41
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.factor_42
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.factor_43
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage14.factor_44
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.factor_45
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.factor_46
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage15.factor_47
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.factor_48
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.factor_49
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage16.factor_50
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.factor_51
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.factor_52
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage17.factor_53
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.factor_54
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.factor_55
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage18.factor_56
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.factor_57
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.factor_58
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage19.factor_59
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.factor_60
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.factor_61
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage20.factor_62
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.factor_63
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.factor_64
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage21.factor_65
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.factor_66
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.factor_67
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage22.factor_68
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.factor_69
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.factor_70
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage23.factor_71
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.factor_72
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.factor_73
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage24.factor_74
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.factor_75
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.factor_76
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage25.factor_77
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.factor_78
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.factor_79
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage26.factor_80
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.factor_81
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.factor_82
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage27.factor_83
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.factor_84
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.factor_85
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage28.factor_86
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.factor_87
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.factor_88
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage29.factor_89
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.factor_90
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.factor_91
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage30.factor_92
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.factor_93
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.factor_94
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage31.factor_95
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.factor_96
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.factor_97
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage32.factor_98
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.factor_99
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.factor_100
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage33.factor_101
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.factor_102
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.factor_103
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage34.factor_104
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.factor_105
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.factor_106
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage35.factor_107
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.factor_108
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.factor_109
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage36.factor_110
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.factor_111
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.factor_112
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage37.factor_113
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.factor_114
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.factor_115
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage38.factor_116
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.factor_117
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.factor_118
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage39.factor_119
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.factor_120
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.factor_121
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage40.factor_122
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.factor_123
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.factor_124
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage41.factor_125
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.factor_126
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.factor_127
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage42.factor_128
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.factor_129
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.factor_130
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage43.factor_131
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.factor_132
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.factor_133
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage44.factor_134
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.factor_135
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.factor_136
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage45.factor_137
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.factor_138
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.factor_139
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage46.factor_140
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.factor_141
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.factor_142
    · exact Cryptopals.SchoofPsi17NineProductsCoeffStage47.factor_143
  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := factorTarget_natDegree_lt; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := factorProduct_natDegree_lt; omega)]

end Cryptopals.SchoofPsi17NineProductsFinal
