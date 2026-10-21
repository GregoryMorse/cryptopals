import SchoofPsi19LowerCoeffStage7
import SchoofPsi19LowerCoeffStage15
import SchoofPsi19LowerCoeffStage23
import SchoofPsi19LowerCoeffStage31
import SchoofPsi19LowerCoeffStage39
import SchoofPsi19LowerCoeffStage47
import SchoofPsi19LowerCoeffStage51
import SchoofPsi19LowerCoeffStage55
import SchoofPsi19LowerCoeffStage59
import SchoofPsi19LowerCoeffStage63
import SchoofPsi19LowerCoeffStage67
import SchoofPsi19LowerCoeffStage71
import SchoofPsi19LowerCoeffStage75
import SchoofPsi19LowerCoeffStage79
import SchoofPsi19LowerCoeffStage83
import SchoofPsi19LowerCoeffStage87
import SchoofPsi19LowerCoeffStage89

/-! Assemble the kernel-checked Ψ19 coefficient certificates into the
    published curve's polynomial Bézout identity. -/
namespace Cryptopals.SchoofPsi19LowerCoprime

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem polynomial_bezout : bezoutSum = 1 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 268
  · interval_cases n
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage0.coeff_0
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage0.coeff_1
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage0.coeff_2
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage1.coeff_3
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage1.coeff_4
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage1.coeff_5
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage2.coeff_6
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage2.coeff_7
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage2.coeff_8
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage3.coeff_9
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage3.coeff_10
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage3.coeff_11
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage4.coeff_12
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage4.coeff_13
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage4.coeff_14
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage5.coeff_15
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage5.coeff_16
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage5.coeff_17
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage6.coeff_18
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage6.coeff_19
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage6.coeff_20
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage7.coeff_21
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage7.coeff_22
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage7.coeff_23
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage8.coeff_24
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage8.coeff_25
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage8.coeff_26
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage9.coeff_27
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage9.coeff_28
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage9.coeff_29
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage10.coeff_30
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage10.coeff_31
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage10.coeff_32
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage11.coeff_33
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage11.coeff_34
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage11.coeff_35
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage12.coeff_36
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage12.coeff_37
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage12.coeff_38
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage13.coeff_39
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage13.coeff_40
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage13.coeff_41
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage14.coeff_42
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage14.coeff_43
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage14.coeff_44
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage15.coeff_45
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage15.coeff_46
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage15.coeff_47
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage16.coeff_48
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage16.coeff_49
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage16.coeff_50
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage17.coeff_51
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage17.coeff_52
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage17.coeff_53
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage18.coeff_54
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage18.coeff_55
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage18.coeff_56
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage19.coeff_57
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage19.coeff_58
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage19.coeff_59
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage20.coeff_60
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage20.coeff_61
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage20.coeff_62
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage21.coeff_63
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage21.coeff_64
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage21.coeff_65
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage22.coeff_66
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage22.coeff_67
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage22.coeff_68
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage23.coeff_69
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage23.coeff_70
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage23.coeff_71
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage24.coeff_72
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage24.coeff_73
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage24.coeff_74
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage25.coeff_75
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage25.coeff_76
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage25.coeff_77
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage26.coeff_78
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage26.coeff_79
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage26.coeff_80
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage27.coeff_81
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage27.coeff_82
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage27.coeff_83
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage28.coeff_84
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage28.coeff_85
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage28.coeff_86
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage29.coeff_87
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage29.coeff_88
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage29.coeff_89
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage30.coeff_90
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage30.coeff_91
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage30.coeff_92
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage31.coeff_93
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage31.coeff_94
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage31.coeff_95
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage32.coeff_96
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage32.coeff_97
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage32.coeff_98
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage33.coeff_99
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage33.coeff_100
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage33.coeff_101
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage34.coeff_102
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage34.coeff_103
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage34.coeff_104
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage35.coeff_105
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage35.coeff_106
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage35.coeff_107
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage36.coeff_108
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage36.coeff_109
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage36.coeff_110
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage37.coeff_111
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage37.coeff_112
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage37.coeff_113
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage38.coeff_114
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage38.coeff_115
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage38.coeff_116
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage39.coeff_117
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage39.coeff_118
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage39.coeff_119
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage40.coeff_120
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage40.coeff_121
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage40.coeff_122
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage41.coeff_123
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage41.coeff_124
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage41.coeff_125
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage42.coeff_126
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage42.coeff_127
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage42.coeff_128
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage43.coeff_129
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage43.coeff_130
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage43.coeff_131
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage44.coeff_132
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage44.coeff_133
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage44.coeff_134
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage45.coeff_135
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage45.coeff_136
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage45.coeff_137
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage46.coeff_138
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage46.coeff_139
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage46.coeff_140
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage47.coeff_141
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage47.coeff_142
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage47.coeff_143
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage48.coeff_144
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage48.coeff_145
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage48.coeff_146
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage49.coeff_147
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage49.coeff_148
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage49.coeff_149
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage50.coeff_150
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage50.coeff_151
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage50.coeff_152
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage51.coeff_153
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage51.coeff_154
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage51.coeff_155
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage52.coeff_156
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage52.coeff_157
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage52.coeff_158
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage53.coeff_159
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage53.coeff_160
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage53.coeff_161
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage54.coeff_162
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage54.coeff_163
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage54.coeff_164
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage55.coeff_165
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage55.coeff_166
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage55.coeff_167
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage56.coeff_168
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage56.coeff_169
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage56.coeff_170
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage57.coeff_171
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage57.coeff_172
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage57.coeff_173
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage58.coeff_174
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage58.coeff_175
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage58.coeff_176
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage59.coeff_177
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage59.coeff_178
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage59.coeff_179
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage60.coeff_180
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage60.coeff_181
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage60.coeff_182
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage61.coeff_183
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage61.coeff_184
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage61.coeff_185
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage62.coeff_186
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage62.coeff_187
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage62.coeff_188
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage63.coeff_189
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage63.coeff_190
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage63.coeff_191
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage64.coeff_192
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage64.coeff_193
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage64.coeff_194
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage65.coeff_195
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage65.coeff_196
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage65.coeff_197
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage66.coeff_198
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage66.coeff_199
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage66.coeff_200
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage67.coeff_201
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage67.coeff_202
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage67.coeff_203
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage68.coeff_204
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage68.coeff_205
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage68.coeff_206
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage69.coeff_207
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage69.coeff_208
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage69.coeff_209
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage70.coeff_210
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage70.coeff_211
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage70.coeff_212
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage71.coeff_213
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage71.coeff_214
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage71.coeff_215
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage72.coeff_216
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage72.coeff_217
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage72.coeff_218
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage73.coeff_219
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage73.coeff_220
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage73.coeff_221
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage74.coeff_222
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage74.coeff_223
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage74.coeff_224
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage75.coeff_225
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage75.coeff_226
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage75.coeff_227
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage76.coeff_228
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage76.coeff_229
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage76.coeff_230
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage77.coeff_231
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage77.coeff_232
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage77.coeff_233
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage78.coeff_234
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage78.coeff_235
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage78.coeff_236
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage79.coeff_237
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage79.coeff_238
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage79.coeff_239
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage80.coeff_240
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage80.coeff_241
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage80.coeff_242
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage81.coeff_243
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage81.coeff_244
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage81.coeff_245
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage82.coeff_246
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage82.coeff_247
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage82.coeff_248
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage83.coeff_249
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage83.coeff_250
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage83.coeff_251
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage84.coeff_252
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage84.coeff_253
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage84.coeff_254
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage85.coeff_255
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage85.coeff_256
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage85.coeff_257
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage86.coeff_258
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage86.coeff_259
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage86.coeff_260
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage87.coeff_261
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage87.coeff_262
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage87.coeff_263
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage88.coeff_264
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage88.coeff_265
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage88.coeff_266
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19LowerCoeffStage89.coeff_267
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

end Cryptopals.SchoofPsi19LowerCoprime
