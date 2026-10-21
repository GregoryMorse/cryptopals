import SchoofPsi19TenAltReducedCoreStage0
import SchoofPsi19TenAltReducedCoreStage1
import SchoofPsi19TenAltReducedCoreStage2
import SchoofPsi19TenAltReducedCoreStage3
import SchoofPsi19TenAltReducedCoreStage4
import SchoofPsi19TenAltReducedCoreStage5
import SchoofPsi19TenAltReducedCoreStage6
import SchoofPsi19TenAltReducedCoreStage7
import SchoofPsi19TenAltReducedCoreStage8
import SchoofPsi19TenAltReducedCoreStage9
import SchoofPsi19TenAltReducedCoreStage10
import SchoofPsi19TenAltReducedCoreStage11
import SchoofPsi19TenAltReducedCoreStage12
import SchoofPsi19TenAltReducedCoreStage13
import SchoofPsi19TenAltReducedCoreStage14
import SchoofPsi19TenAltReducedCoreStage15
import SchoofPsi19TenAltReducedCoreStage16
import SchoofPsi19TenAltReducedCoreStage17
import SchoofPsi19TenAltReducedCoreStage18
import SchoofPsi19TenAltReducedCoreStage19
import SchoofPsi19TenAltReducedCoreStage20
import SchoofPsi19TenAltReducedCoreStage21
import SchoofPsi19TenAltReducedCoreStage22
import SchoofPsi19TenAltReducedCoreStage23
import SchoofPsi19TenAltReducedCoreStage24
import SchoofPsi19TenAltReducedCoreStage25
import SchoofPsi19TenAltReducedCoreStage26
import SchoofPsi19TenAltReducedCoreStage27
import SchoofPsi19TenAltReducedCoreStage28
import SchoofPsi19TenAltReducedCoreStage29
import SchoofPsi19TenAltReducedCoreStage30
import SchoofPsi19TenAltReducedCoreStage31
import SchoofPsi19TenAltReducedCoreStage32
import SchoofPsi19TenAltReducedCoreStage33
import SchoofPsi19TenAltReducedCoreStage34
import SchoofPsi19TenAltReducedCoreStage35
import SchoofPsi19TenAltReducedCoreStage36
import SchoofPsi19TenAltReducedCoreStage37
import SchoofPsi19TenAltReducedCoreStage38
import SchoofPsi19TenAltReducedCoreStage39
import SchoofPsi19TenAltReducedCoreStage40
import SchoofPsi19TenAltReducedCoreStage41
import SchoofPsi19TenAltReducedCoreStage42
import SchoofPsi19TenAltReducedCoreStage43
import SchoofPsi19TenAltReducedCoreStage44
import SchoofPsi19TenAltReducedCoreStage45
import SchoofPsi19TenAltReducedCoreStage46
import SchoofPsi19TenAltReducedCoreStage47
import SchoofPsi19TenAltReducedCoreStage48
import SchoofPsi19TenAltReducedCoreStage49
import SchoofPsi19TenAltReducedCoreStage50
import SchoofPsi19TenAltReducedCoreStage51
import SchoofPsi19TenAltReducedCoreStage52
import SchoofPsi19TenAltReducedCoreStage53
import SchoofPsi19TenAltReducedCoreStage54
import SchoofPsi19TenAltReducedSlopeFinal

namespace Cryptopals.SchoofPsi19TenAltReducedCoreFinal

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

theorem checked : denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * denote slopeFactor ^ 2 + denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2 * (denote Cryptopals.SchoofPsi19ClassicalData.tenCube * denote Cryptopals.SchoofPsi11SixData.coefficients) - 2 * (denote Cryptopals.SchoofPsi13ScalarData.two.x.constant * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2) * denote Cryptopals.SchoofPsi19ClassicalData.tenSquare = denote Cryptopals.SchoofPsi19TenAltData.phi10 * denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2 := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 164
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage30.coeff_90
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage30.coeff_91
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage30.coeff_92
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage31.coeff_93
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage31.coeff_94
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage31.coeff_95
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage32.coeff_96
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage32.coeff_97
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage32.coeff_98
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage33.coeff_99
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage33.coeff_100
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage33.coeff_101
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage34.coeff_102
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage34.coeff_103
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage34.coeff_104
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage35.coeff_105
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage35.coeff_106
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage35.coeff_107
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage36.coeff_108
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage36.coeff_109
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage36.coeff_110
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage37.coeff_111
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage37.coeff_112
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage37.coeff_113
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage38.coeff_114
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage38.coeff_115
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage38.coeff_116
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage39.coeff_117
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage39.coeff_118
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage39.coeff_119
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage40.coeff_120
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage40.coeff_121
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage40.coeff_122
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage41.coeff_123
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage41.coeff_124
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage41.coeff_125
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage42.coeff_126
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage42.coeff_127
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage42.coeff_128
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage43.coeff_129
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage43.coeff_130
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage43.coeff_131
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage44.coeff_132
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage44.coeff_133
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage44.coeff_134
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage45.coeff_135
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage45.coeff_136
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage45.coeff_137
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage46.coeff_138
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage46.coeff_139
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage46.coeff_140
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage47.coeff_141
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage47.coeff_142
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage47.coeff_143
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage48.coeff_144
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage48.coeff_145
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage48.coeff_146
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage49.coeff_147
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage49.coeff_148
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage49.coeff_149
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage50.coeff_150
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage50.coeff_151
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage50.coeff_152
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage51.coeff_153
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage51.coeff_154
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage51.coeff_155
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage52.coeff_156
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage52.coeff_157
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage52.coeff_158
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage53.coeff_159
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage53.coeff_160
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage53.coeff_161
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage54.coeff_162
    · exact Cryptopals.SchoofPsi19TenAltReducedCoreStage54.coeff_163
  ·
    let S :=
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2
    let L := denote slopeFactor
    let TC := denote Cryptopals.SchoofPsi19ClassicalData.tenCube
    let T6 := denote Cryptopals.SchoofPsi11SixData.coefficients
    let U := denote Cryptopals.SchoofPsi13ScalarData.two.x.constant
    let Q := denote Cryptopals.SchoofPsi17EightXData.psi8SqPsi2
    let TS := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare
    let Phi := denote Cryptopals.SchoofPsi19TenAltData.phi10
    have hS : S.natDegree < 4 :=
      degree _ 4 (by decide) (by decide)
    have hL : L.natDegree < 81 :=
      degree _ 81 (by decide) (by decide)
    have hTC : TC.natDegree < 145 :=
      degree _ 145 (by decide) (by decide)
    have hT6 : T6.natDegree < 17 :=
      degree _ 17 (by decide) (by decide)
    have hU : U.natDegree < 5 :=
      degree _ 5 (by decide) (by decide)
    have hQ : Q.natDegree < 64 :=
      degree _ 64 (by decide) (by decide)
    have hTS : TS.natDegree < 97 :=
      degree _ 97 (by decide) (by decide)
    have hPhi : Phi.natDegree < 101 :=
      degree _ 101 (by decide) (by decide)
    have hTwo : (2 : Polynomial (ZMod field)).natDegree = 0 := by norm_num
    have pL := Polynomial.natDegree_pow_le (p := L) (n := 2)
    have m1 := Polynomial.natDegree_mul_le (p := S) (q := L ^ 2)
    have m2a := Polynomial.natDegree_mul_le (p := TC) (q := T6)
    have m2 := Polynomial.natDegree_mul_le (p := S) (q := TC * T6)
    have m3a := Polynomial.natDegree_mul_le (p := U) (q := Q)
    have m3b := Polynomial.natDegree_mul_le
      (p := (2 : Polynomial (ZMod field))) (q := U * Q)
    have m3 := Polynomial.natDegree_mul_le (p := 2 * (U * Q)) (q := TS)
    have sumBound := Polynomial.natDegree_add_le
      (S * L ^ 2) (S * (TC * T6))
    have diffBound := Polynomial.natDegree_sub_le
      (S * L ^ 2 + S * (TC * T6)) (2 * (U * Q) * TS)
    have rightBound := Polynomial.natDegree_mul_le (p := Phi) (q := Q)
    change (S * L ^ 2 + S * (TC * T6) - 2 * (U * Q) * TS).coeff i =
      (Phi * Q).coeff i
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt (by omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]

end Cryptopals.SchoofPsi19TenAltReducedCoreFinal
