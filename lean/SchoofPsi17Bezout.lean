import SchoofPsi17CoeffStage7
import SchoofPsi17CoeffStage15
import SchoofPsi17CoeffStage23
import SchoofPsi17CoeffStage31
import SchoofPsi17CoeffStage39
import SchoofPsi17CoeffStage47
import SchoofPsi17CoeffStage55
import SchoofPsi17CoeffStage63
import SchoofPsi17CoeffStage67
import SchoofPsi17CoeffStage71
import SchoofPsi17CoeffStage75
import SchoofPsi17CoeffStage79
import SchoofPsi17CoeffStage83
import SchoofPsi17CoeffStage87
import SchoofPsi17CoeffStage91
import SchoofPsi17CoeffStage95

/-! Assemble the kernel-checked Ψ17 coefficient certificates into the
    published curve's polynomial Bézout identity. -/
namespace Cryptopals.SchoofPsi17Bezout

open Cryptopals.SchoofPsi17BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem polynomial_bezout : bezoutSum = 1 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 287
  · interval_cases n
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage0.coeff_0
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage0.coeff_1
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage0.coeff_2
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage1.coeff_3
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage1.coeff_4
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage1.coeff_5
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage2.coeff_6
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage2.coeff_7
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage2.coeff_8
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage3.coeff_9
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage3.coeff_10
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage3.coeff_11
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage4.coeff_12
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage4.coeff_13
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage4.coeff_14
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage5.coeff_15
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage5.coeff_16
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage5.coeff_17
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage6.coeff_18
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage6.coeff_19
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage6.coeff_20
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage7.coeff_21
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage7.coeff_22
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage7.coeff_23
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage8.coeff_24
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage8.coeff_25
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage8.coeff_26
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage9.coeff_27
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage9.coeff_28
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage9.coeff_29
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage10.coeff_30
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage10.coeff_31
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage10.coeff_32
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage11.coeff_33
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage11.coeff_34
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage11.coeff_35
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage12.coeff_36
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage12.coeff_37
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage12.coeff_38
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage13.coeff_39
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage13.coeff_40
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage13.coeff_41
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage14.coeff_42
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage14.coeff_43
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage14.coeff_44
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage15.coeff_45
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage15.coeff_46
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage15.coeff_47
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage16.coeff_48
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage16.coeff_49
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage16.coeff_50
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage17.coeff_51
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage17.coeff_52
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage17.coeff_53
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage18.coeff_54
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage18.coeff_55
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage18.coeff_56
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage19.coeff_57
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage19.coeff_58
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage19.coeff_59
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage20.coeff_60
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage20.coeff_61
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage20.coeff_62
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage21.coeff_63
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage21.coeff_64
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage21.coeff_65
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage22.coeff_66
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage22.coeff_67
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage22.coeff_68
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage23.coeff_69
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage23.coeff_70
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage23.coeff_71
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage24.coeff_72
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage24.coeff_73
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage24.coeff_74
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage25.coeff_75
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage25.coeff_76
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage25.coeff_77
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage26.coeff_78
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage26.coeff_79
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage26.coeff_80
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage27.coeff_81
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage27.coeff_82
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage27.coeff_83
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage28.coeff_84
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage28.coeff_85
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage28.coeff_86
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage29.coeff_87
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage29.coeff_88
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage29.coeff_89
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage30.coeff_90
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage30.coeff_91
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage30.coeff_92
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage31.coeff_93
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage31.coeff_94
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage31.coeff_95
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage32.coeff_96
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage32.coeff_97
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage32.coeff_98
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage33.coeff_99
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage33.coeff_100
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage33.coeff_101
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage34.coeff_102
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage34.coeff_103
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage34.coeff_104
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage35.coeff_105
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage35.coeff_106
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage35.coeff_107
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage36.coeff_108
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage36.coeff_109
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage36.coeff_110
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage37.coeff_111
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage37.coeff_112
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage37.coeff_113
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage38.coeff_114
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage38.coeff_115
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage38.coeff_116
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage39.coeff_117
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage39.coeff_118
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage39.coeff_119
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage40.coeff_120
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage40.coeff_121
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage40.coeff_122
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage41.coeff_123
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage41.coeff_124
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage41.coeff_125
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage42.coeff_126
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage42.coeff_127
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage42.coeff_128
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage43.coeff_129
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage43.coeff_130
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage43.coeff_131
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage44.coeff_132
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage44.coeff_133
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage44.coeff_134
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage45.coeff_135
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage45.coeff_136
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage45.coeff_137
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage46.coeff_138
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage46.coeff_139
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage46.coeff_140
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage47.coeff_141
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage47.coeff_142
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage47.coeff_143
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage48.coeff_144
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage48.coeff_145
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage48.coeff_146
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage49.coeff_147
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage49.coeff_148
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage49.coeff_149
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage50.coeff_150
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage50.coeff_151
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage50.coeff_152
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage51.coeff_153
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage51.coeff_154
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage51.coeff_155
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage52.coeff_156
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage52.coeff_157
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage52.coeff_158
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage53.coeff_159
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage53.coeff_160
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage53.coeff_161
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage54.coeff_162
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage54.coeff_163
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage54.coeff_164
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage55.coeff_165
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage55.coeff_166
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage55.coeff_167
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage56.coeff_168
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage56.coeff_169
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage56.coeff_170
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage57.coeff_171
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage57.coeff_172
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage57.coeff_173
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage58.coeff_174
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage58.coeff_175
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage58.coeff_176
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage59.coeff_177
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage59.coeff_178
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage59.coeff_179
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage60.coeff_180
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage60.coeff_181
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage60.coeff_182
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage61.coeff_183
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage61.coeff_184
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage61.coeff_185
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage62.coeff_186
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage62.coeff_187
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage62.coeff_188
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage63.coeff_189
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage63.coeff_190
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage63.coeff_191
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage64.coeff_192
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage64.coeff_193
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage64.coeff_194
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage65.coeff_195
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage65.coeff_196
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage65.coeff_197
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage66.coeff_198
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage66.coeff_199
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage66.coeff_200
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage67.coeff_201
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage67.coeff_202
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage67.coeff_203
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage68.coeff_204
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage68.coeff_205
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage68.coeff_206
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage69.coeff_207
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage69.coeff_208
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage69.coeff_209
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage70.coeff_210
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage70.coeff_211
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage70.coeff_212
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage71.coeff_213
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage71.coeff_214
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage71.coeff_215
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage72.coeff_216
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage72.coeff_217
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage72.coeff_218
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage73.coeff_219
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage73.coeff_220
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage73.coeff_221
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage74.coeff_222
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage74.coeff_223
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage74.coeff_224
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage75.coeff_225
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage75.coeff_226
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage75.coeff_227
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage76.coeff_228
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage76.coeff_229
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage76.coeff_230
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage77.coeff_231
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage77.coeff_232
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage77.coeff_233
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage78.coeff_234
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage78.coeff_235
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage78.coeff_236
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage79.coeff_237
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage79.coeff_238
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage79.coeff_239
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage80.coeff_240
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage80.coeff_241
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage80.coeff_242
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage81.coeff_243
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage81.coeff_244
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage81.coeff_245
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage82.coeff_246
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage82.coeff_247
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage82.coeff_248
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage83.coeff_249
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage83.coeff_250
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage83.coeff_251
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage84.coeff_252
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage84.coeff_253
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage84.coeff_254
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage85.coeff_255
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage85.coeff_256
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage85.coeff_257
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage86.coeff_258
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage86.coeff_259
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage86.coeff_260
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage87.coeff_261
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage87.coeff_262
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage87.coeff_263
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage88.coeff_264
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage88.coeff_265
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage88.coeff_266
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage89.coeff_267
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage89.coeff_268
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage89.coeff_269
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage90.coeff_270
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage90.coeff_271
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage90.coeff_272
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage91.coeff_273
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage91.coeff_274
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage91.coeff_275
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage92.coeff_276
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage92.coeff_277
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage92.coeff_278
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage93.coeff_279
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage93.coeff_280
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage93.coeff_281
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage94.coeff_282
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage94.coeff_283
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage94.coeff_284
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage95.coeff_285
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi17CoeffStage95.coeff_286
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
          (integerDerivative field coefficients)))) = 1 := by
  rw [sourceIntegerAdd_correct, multiplyIntegerLoops_correct,
    multiplyIntegerLoops_correct]
  exact polynomial_bezout

theorem coefficients_squarefree :
    Squarefree (fromCoefficients (castCoefficients field coefficients)) := by
  have derivativeMeaning := integerDerivative_correct field coefficients
  have bezout := polynomial_bezout
  unfold bezoutSum at bezout
  rw [derivativeMeaning] at bezout
  have coprime : IsCoprime
      (fromCoefficients (castCoefficients field coefficients))
      (fromCoefficients (castCoefficients field coefficients)).derivative :=
    ⟨fromCoefficients (castCoefficients field bezoutLeft),
      fromCoefficients (castCoefficients field bezoutRight), bezout⟩
  have separable := (Polynomial.separable_def _).mpr coprime
  exact PerfectField.separable_iff_squarefree.mp separable

end Cryptopals.SchoofPsi17Bezout
