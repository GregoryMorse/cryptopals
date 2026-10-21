import SchoofPsi19TenAltProductCoeffStage0
import SchoofPsi19TenAltProductCoeffStage1
import SchoofPsi19TenAltProductCoeffStage2
import SchoofPsi19TenAltProductCoeffStage3
import SchoofPsi19TenAltProductCoeffStage4
import SchoofPsi19TenAltProductCoeffStage5
import SchoofPsi19TenAltProductCoeffStage6
import SchoofPsi19TenAltProductCoeffStage7
import SchoofPsi19TenAltProductCoeffStage8
import SchoofPsi19TenAltProductCoeffStage9
import SchoofPsi19TenAltProductCoeffStage10
import SchoofPsi19TenAltProductCoeffStage11
import SchoofPsi19TenAltProductCoeffStage12
import SchoofPsi19TenAltProductCoeffStage13
import SchoofPsi19TenAltProductCoeffStage14
import SchoofPsi19TenAltProductCoeffStage15
import SchoofPsi19TenAltProductCoeffStage16
import SchoofPsi19TenAltProductCoeffStage17
import SchoofPsi19TenAltProductCoeffStage18
import SchoofPsi19TenAltProductCoeffStage19
import SchoofPsi19TenAltProductCoeffStage20
import SchoofPsi19TenAltProductCoeffStage21
import SchoofPsi19TenAltProductCoeffStage22
import SchoofPsi19TenAltProductCoeffStage23
import SchoofPsi19TenAltProductCoeffStage24
import SchoofPsi19TenAltProductCoeffStage25
import SchoofPsi19TenAltProductCoeffStage26
import SchoofPsi19TenAltProductCoeffStage27
import SchoofPsi19TenAltProductCoeffStage28
import SchoofPsi19TenAltProductCoeffStage29
import SchoofPsi19TenAltProductCoeffStage30
import SchoofPsi19TenAltProductCoeffStage31
import SchoofPsi19TenAltProductCoeffStage32
import SchoofPsi19TenAltProductCoeffStage33
import SchoofPsi19TenAltProductCoeffStage34
import SchoofPsi19TenAltProductCoeffStage35
import SchoofPsi19TenAltProductCoeffStage36
import SchoofPsi19TenAltProductCoeffStage37
import SchoofPsi19TenAltProductCoeffStage38
import SchoofPsi19TenAltProductCoeffStage39
import SchoofPsi19TenAltProductCoeffStage40
import SchoofPsi19TenAltProductCoeffStage41
import SchoofPsi19TenAltProductCoeffStage42
import SchoofPsi19TenAltProductCoeffStage43
import SchoofPsi19TenAltProductCoeffStage44
import SchoofPsi19TenAltProductCoeffStage45
import SchoofPsi19TenAltProductCoeffStage46
import SchoofPsi19TenAltProductCoeffStage47
import SchoofPsi19TenAltProductCoeffStage48
import SchoofPsi19TenAltProductCoeffStage49
import SchoofPsi19TenAltProductCoeffStage50
import SchoofPsi19TenAltProductCoeffStage51
import SchoofPsi19TenAltProductCoeffStage52
import SchoofPsi19TenAltProductCoeffStage53
import SchoofPsi19TenAltProductCoeffStage54
import SchoofPsi19TenAltProductCoeffStage55
import SchoofPsi19TenAltProductCoeffStage56
import SchoofPsi19TenAltProductCoeffStage57
import SchoofPsi19TenAltProductCoeffStage58
import SchoofPsi19TenAltProductCoeffStage59
import SchoofPsi19TenAltProductCoeffStage60
import SchoofPsi19TenAltProductCoeffStage61
import SchoofPsi19TenAltProductCoeffStage62
import SchoofPsi19TenAltProductCoeffStage63
import SchoofPsi19TenAltProductCoeffStage64
import SchoofPsi19TenAltProductCoeffStage65
import SchoofPsi19TenAltProductCoeffStage66
import SchoofPsi19TenAltProductCoeffStage67

namespace Cryptopals.SchoofPsi19TenAltProductFinal

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

private abbrev field : ℕ := 233970423115425145524320034830162017933

private theorem phi10_degree : (denote phi10).natDegree < 101 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field phi10) (by decide)
  simp only [castCoefficients_length] at h
  have len : phi10.length = 101 := by decide
  rw [len] at h
  exact h

private theorem factor_degree : (denote factor).natDegree < 102 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field factor) (by decide)
  simp only [castCoefficients_length] at h
  have len : factor.length = 102 := by decide
  rw [len] at h
  exact h

private theorem source_degree : (denote sourceX).natDegree < 202 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field sourceX) (by decide)
  simp only [castCoefficients_length] at h
  have len : sourceX.length = 202 := by decide
  rw [len] at h
  exact h

private theorem product_degree :
    (denote phi10 * denote factor).natDegree < 202 := by
  have h := Polynomial.natDegree_mul_le
    (p := denote phi10) (q := denote factor)
  have hp := phi10_degree
  have hf := factor_degree
  omega

theorem checked : denote phi10 * denote factor = denote sourceX := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 202
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage30.coeff_90
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage30.coeff_91
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage30.coeff_92
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage31.coeff_93
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage31.coeff_94
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage31.coeff_95
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage32.coeff_96
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage32.coeff_97
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage32.coeff_98
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage33.coeff_99
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage33.coeff_100
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage33.coeff_101
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage34.coeff_102
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage34.coeff_103
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage34.coeff_104
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage35.coeff_105
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage35.coeff_106
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage35.coeff_107
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage36.coeff_108
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage36.coeff_109
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage36.coeff_110
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage37.coeff_111
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage37.coeff_112
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage37.coeff_113
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage38.coeff_114
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage38.coeff_115
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage38.coeff_116
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage39.coeff_117
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage39.coeff_118
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage39.coeff_119
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage40.coeff_120
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage40.coeff_121
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage40.coeff_122
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage41.coeff_123
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage41.coeff_124
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage41.coeff_125
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage42.coeff_126
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage42.coeff_127
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage42.coeff_128
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage43.coeff_129
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage43.coeff_130
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage43.coeff_131
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage44.coeff_132
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage44.coeff_133
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage44.coeff_134
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage45.coeff_135
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage45.coeff_136
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage45.coeff_137
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage46.coeff_138
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage46.coeff_139
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage46.coeff_140
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage47.coeff_141
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage47.coeff_142
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage47.coeff_143
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage48.coeff_144
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage48.coeff_145
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage48.coeff_146
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage49.coeff_147
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage49.coeff_148
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage49.coeff_149
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage50.coeff_150
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage50.coeff_151
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage50.coeff_152
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage51.coeff_153
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage51.coeff_154
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage51.coeff_155
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage52.coeff_156
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage52.coeff_157
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage52.coeff_158
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage53.coeff_159
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage53.coeff_160
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage53.coeff_161
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage54.coeff_162
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage54.coeff_163
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage54.coeff_164
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage55.coeff_165
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage55.coeff_166
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage55.coeff_167
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage56.coeff_168
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage56.coeff_169
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage56.coeff_170
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage57.coeff_171
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage57.coeff_172
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage57.coeff_173
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage58.coeff_174
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage58.coeff_175
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage58.coeff_176
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage59.coeff_177
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage59.coeff_178
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage59.coeff_179
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage60.coeff_180
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage60.coeff_181
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage60.coeff_182
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage61.coeff_183
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage61.coeff_184
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage61.coeff_185
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage62.coeff_186
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage62.coeff_187
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage62.coeff_188
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage63.coeff_189
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage63.coeff_190
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage63.coeff_191
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage64.coeff_192
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage64.coeff_193
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage64.coeff_194
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage65.coeff_195
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage65.coeff_196
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage65.coeff_197
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage66.coeff_198
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage66.coeff_199
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage66.coeff_200
    · exact Cryptopals.SchoofPsi19TenAltProductCoeffStage67.coeff_201
  · rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := product_degree; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := source_degree; omega)]

end Cryptopals.SchoofPsi19TenAltProductFinal
