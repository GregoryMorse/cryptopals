import SchoofPsi17LowerCoeffStage7
import SchoofPsi17LowerCoeffStage15
import SchoofPsi17LowerCoeffStage23
import SchoofPsi17LowerCoeffStage31
import SchoofPsi17LowerCoeffStage39
import SchoofPsi17LowerCoeffStage47
import SchoofPsi17LowerCoeffStage51
import SchoofPsi17LowerCoeffStage55
import SchoofPsi17LowerCoeffStage59
import SchoofPsi17LowerCoeffStage63
import SchoofPsi17LowerCoeffStage67
import SchoofPsi17LowerCoeffStage71

/-! Assemble the kernel-checked Ψ17 coefficient certificates into the
    published curve's polynomial Bézout identity. -/
namespace Cryptopals.SchoofPsi17LowerCoprime

open Cryptopals.SchoofPsi17LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem polynomial_bezout : bezoutSum = 1 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 214
  · interval_cases n
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage0.coeff_0
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage0.coeff_1
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage0.coeff_2
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage1.coeff_3
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage1.coeff_4
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage1.coeff_5
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage2.coeff_6
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage2.coeff_7
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage2.coeff_8
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage3.coeff_9
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage3.coeff_10
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage3.coeff_11
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage4.coeff_12
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage4.coeff_13
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage4.coeff_14
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage5.coeff_15
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage5.coeff_16
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage5.coeff_17
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage6.coeff_18
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage6.coeff_19
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage6.coeff_20
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage7.coeff_21
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage7.coeff_22
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage7.coeff_23
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage8.coeff_24
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage8.coeff_25
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage8.coeff_26
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage9.coeff_27
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage9.coeff_28
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage9.coeff_29
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage10.coeff_30
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage10.coeff_31
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage10.coeff_32
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage11.coeff_33
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage11.coeff_34
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage11.coeff_35
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage12.coeff_36
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage12.coeff_37
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage12.coeff_38
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage13.coeff_39
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage13.coeff_40
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage13.coeff_41
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage14.coeff_42
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage14.coeff_43
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage14.coeff_44
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage15.coeff_45
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage15.coeff_46
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage15.coeff_47
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage16.coeff_48
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage16.coeff_49
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage16.coeff_50
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage17.coeff_51
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage17.coeff_52
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage17.coeff_53
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage18.coeff_54
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage18.coeff_55
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage18.coeff_56
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage19.coeff_57
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage19.coeff_58
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage19.coeff_59
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage20.coeff_60
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage20.coeff_61
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage20.coeff_62
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage21.coeff_63
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage21.coeff_64
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage21.coeff_65
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage22.coeff_66
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage22.coeff_67
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage22.coeff_68
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage23.coeff_69
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage23.coeff_70
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage23.coeff_71
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage24.coeff_72
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage24.coeff_73
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage24.coeff_74
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage25.coeff_75
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage25.coeff_76
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage25.coeff_77
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage26.coeff_78
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage26.coeff_79
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage26.coeff_80
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage27.coeff_81
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage27.coeff_82
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage27.coeff_83
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage28.coeff_84
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage28.coeff_85
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage28.coeff_86
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage29.coeff_87
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage29.coeff_88
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage29.coeff_89
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage30.coeff_90
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage30.coeff_91
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage30.coeff_92
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage31.coeff_93
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage31.coeff_94
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage31.coeff_95
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage32.coeff_96
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage32.coeff_97
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage32.coeff_98
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage33.coeff_99
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage33.coeff_100
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage33.coeff_101
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage34.coeff_102
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage34.coeff_103
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage34.coeff_104
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage35.coeff_105
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage35.coeff_106
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage35.coeff_107
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage36.coeff_108
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage36.coeff_109
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage36.coeff_110
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage37.coeff_111
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage37.coeff_112
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage37.coeff_113
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage38.coeff_114
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage38.coeff_115
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage38.coeff_116
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage39.coeff_117
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage39.coeff_118
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage39.coeff_119
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage40.coeff_120
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage40.coeff_121
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage40.coeff_122
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage41.coeff_123
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage41.coeff_124
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage41.coeff_125
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage42.coeff_126
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage42.coeff_127
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage42.coeff_128
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage43.coeff_129
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage43.coeff_130
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage43.coeff_131
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage44.coeff_132
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage44.coeff_133
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage44.coeff_134
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage45.coeff_135
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage45.coeff_136
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage45.coeff_137
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage46.coeff_138
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage46.coeff_139
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage46.coeff_140
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage47.coeff_141
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage47.coeff_142
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage47.coeff_143
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage48.coeff_144
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage48.coeff_145
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage48.coeff_146
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage49.coeff_147
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage49.coeff_148
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage49.coeff_149
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage50.coeff_150
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage50.coeff_151
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage50.coeff_152
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage51.coeff_153
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage51.coeff_154
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage51.coeff_155
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage52.coeff_156
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage52.coeff_157
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage52.coeff_158
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage53.coeff_159
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage53.coeff_160
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage53.coeff_161
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage54.coeff_162
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage54.coeff_163
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage54.coeff_164
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage55.coeff_165
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage55.coeff_166
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage55.coeff_167
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage56.coeff_168
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage56.coeff_169
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage56.coeff_170
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage57.coeff_171
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage57.coeff_172
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage57.coeff_173
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage58.coeff_174
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage58.coeff_175
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage58.coeff_176
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage59.coeff_177
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage59.coeff_178
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage59.coeff_179
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage60.coeff_180
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage60.coeff_181
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage60.coeff_182
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage61.coeff_183
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage61.coeff_184
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage61.coeff_185
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage62.coeff_186
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage62.coeff_187
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage62.coeff_188
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage63.coeff_189
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage63.coeff_190
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage63.coeff_191
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage64.coeff_192
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage64.coeff_193
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage64.coeff_194
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage65.coeff_195
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage65.coeff_196
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage65.coeff_197
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage66.coeff_198
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage66.coeff_199
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage66.coeff_200
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage67.coeff_201
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage67.coeff_202
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage67.coeff_203
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage68.coeff_204
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage68.coeff_205
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage68.coeff_206
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage69.coeff_207
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage69.coeff_208
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage69.coeff_209
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage70.coeff_210
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage70.coeff_211
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage70.coeff_212
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17LowerCoeffStage71.coeff_213
  · have outside : bezoutSum.natDegree < n := by
      have bound := bezoutSum_natDegree_lt
      omega
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt outside]
    have nonzero : n ≠ 0 := by omega
    simp [Polynomial.coeff_one, nonzero]

theorem source_bezout :
    fromCoefficients (castCoefficients field
      (sourceIntegerAdd field
        (multiplyIntegerLoops field bezoutLeft coefficients)
        (multiplyIntegerLoops field bezoutRight
          (lowerProduct)))) = 1 := by
  rw [sourceIntegerAdd_correct, multiplyIntegerLoops_correct,
    multiplyIntegerLoops_correct]
  exact polynomial_bezout

theorem coefficients_coprime_lowerProduct :
    IsCoprime
      (fromCoefficients (castCoefficients field coefficients))
      (fromCoefficients (castCoefficients field lowerProduct)) := by
  have h := polynomial_bezout
  unfold bezoutSum at h
  exact ⟨fromCoefficients (castCoefficients field bezoutLeft),
    fromCoefficients (castCoefficients field bezoutRight), h⟩

end Cryptopals.SchoofPsi17LowerCoprime
