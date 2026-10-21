import SchoofPsi19SevenEightCoeffStage7
import SchoofPsi19SevenEightCoeffStage15
import SchoofPsi19SevenEightCoeffStage23
import SchoofPsi19SevenEightCoeffStage31
import SchoofPsi19SevenEightCoeffStage39
import SchoofPsi19SevenEightCoeffStage47
import SchoofPsi19SevenEightCoeffStage51
import SchoofPsi19SevenEightCoeffStage55
import SchoofPsi19SevenEightCoeffStage59
import SchoofPsi19SevenEightCoeffStage63
import SchoofPsi19SevenEightCoeffStage67
import SchoofPsi19SevenEightCoeffStage71
import SchoofPsi19SevenEightCoeffStage75
import SchoofPsi19SevenEightCoeffStage77

/-! Assemble the kernel-checked Ψ19 coefficient certificates into the
    published curve's polynomial Bézout identity. -/
namespace Cryptopals.SchoofPsi19SevenEightCoprime

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem polynomial_bezout : bezoutSum = 1 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 234
  · interval_cases n
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage0.coeff_0
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage0.coeff_1
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage0.coeff_2
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage1.coeff_3
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage1.coeff_4
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage1.coeff_5
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage2.coeff_6
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage2.coeff_7
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage2.coeff_8
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage3.coeff_9
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage3.coeff_10
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage3.coeff_11
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage4.coeff_12
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage4.coeff_13
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage4.coeff_14
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage5.coeff_15
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage5.coeff_16
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage5.coeff_17
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage6.coeff_18
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage6.coeff_19
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage6.coeff_20
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage7.coeff_21
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage7.coeff_22
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage7.coeff_23
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage8.coeff_24
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage8.coeff_25
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage8.coeff_26
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage9.coeff_27
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage9.coeff_28
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage9.coeff_29
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage10.coeff_30
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage10.coeff_31
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage10.coeff_32
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage11.coeff_33
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage11.coeff_34
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage11.coeff_35
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage12.coeff_36
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage12.coeff_37
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage12.coeff_38
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage13.coeff_39
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage13.coeff_40
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage13.coeff_41
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage14.coeff_42
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage14.coeff_43
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage14.coeff_44
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage15.coeff_45
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage15.coeff_46
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage15.coeff_47
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage16.coeff_48
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage16.coeff_49
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage16.coeff_50
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage17.coeff_51
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage17.coeff_52
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage17.coeff_53
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage18.coeff_54
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage18.coeff_55
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage18.coeff_56
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage19.coeff_57
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage19.coeff_58
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage19.coeff_59
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage20.coeff_60
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage20.coeff_61
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage20.coeff_62
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage21.coeff_63
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage21.coeff_64
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage21.coeff_65
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage22.coeff_66
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage22.coeff_67
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage22.coeff_68
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage23.coeff_69
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage23.coeff_70
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage23.coeff_71
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage24.coeff_72
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage24.coeff_73
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage24.coeff_74
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage25.coeff_75
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage25.coeff_76
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage25.coeff_77
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage26.coeff_78
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage26.coeff_79
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage26.coeff_80
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage27.coeff_81
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage27.coeff_82
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage27.coeff_83
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage28.coeff_84
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage28.coeff_85
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage28.coeff_86
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage29.coeff_87
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage29.coeff_88
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage29.coeff_89
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage30.coeff_90
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage30.coeff_91
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage30.coeff_92
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage31.coeff_93
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage31.coeff_94
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage31.coeff_95
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage32.coeff_96
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage32.coeff_97
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage32.coeff_98
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage33.coeff_99
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage33.coeff_100
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage33.coeff_101
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage34.coeff_102
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage34.coeff_103
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage34.coeff_104
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage35.coeff_105
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage35.coeff_106
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage35.coeff_107
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage36.coeff_108
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage36.coeff_109
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage36.coeff_110
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage37.coeff_111
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage37.coeff_112
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage37.coeff_113
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage38.coeff_114
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage38.coeff_115
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage38.coeff_116
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage39.coeff_117
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage39.coeff_118
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage39.coeff_119
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage40.coeff_120
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage40.coeff_121
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage40.coeff_122
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage41.coeff_123
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage41.coeff_124
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage41.coeff_125
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage42.coeff_126
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage42.coeff_127
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage42.coeff_128
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage43.coeff_129
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage43.coeff_130
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage43.coeff_131
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage44.coeff_132
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage44.coeff_133
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage44.coeff_134
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage45.coeff_135
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage45.coeff_136
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage45.coeff_137
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage46.coeff_138
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage46.coeff_139
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage46.coeff_140
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage47.coeff_141
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage47.coeff_142
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage47.coeff_143
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage48.coeff_144
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage48.coeff_145
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage48.coeff_146
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage49.coeff_147
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage49.coeff_148
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage49.coeff_149
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage50.coeff_150
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage50.coeff_151
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage50.coeff_152
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage51.coeff_153
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage51.coeff_154
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage51.coeff_155
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage52.coeff_156
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage52.coeff_157
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage52.coeff_158
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage53.coeff_159
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage53.coeff_160
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage53.coeff_161
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage54.coeff_162
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage54.coeff_163
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage54.coeff_164
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage55.coeff_165
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage55.coeff_166
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage55.coeff_167
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage56.coeff_168
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage56.coeff_169
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage56.coeff_170
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage57.coeff_171
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage57.coeff_172
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage57.coeff_173
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage58.coeff_174
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage58.coeff_175
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage58.coeff_176
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage59.coeff_177
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage59.coeff_178
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage59.coeff_179
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage60.coeff_180
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage60.coeff_181
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage60.coeff_182
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage61.coeff_183
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage61.coeff_184
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage61.coeff_185
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage62.coeff_186
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage62.coeff_187
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage62.coeff_188
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage63.coeff_189
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage63.coeff_190
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage63.coeff_191
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage64.coeff_192
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage64.coeff_193
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage64.coeff_194
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage65.coeff_195
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage65.coeff_196
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage65.coeff_197
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage66.coeff_198
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage66.coeff_199
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage66.coeff_200
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage67.coeff_201
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage67.coeff_202
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage67.coeff_203
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage68.coeff_204
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage68.coeff_205
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage68.coeff_206
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage69.coeff_207
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage69.coeff_208
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage69.coeff_209
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage70.coeff_210
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage70.coeff_211
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage70.coeff_212
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage71.coeff_213
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage71.coeff_214
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage71.coeff_215
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage72.coeff_216
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage72.coeff_217
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage72.coeff_218
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage73.coeff_219
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage73.coeff_220
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage73.coeff_221
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage74.coeff_222
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage74.coeff_223
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage74.coeff_224
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage75.coeff_225
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage75.coeff_226
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage75.coeff_227
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage76.coeff_228
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage76.coeff_229
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage76.coeff_230
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage77.coeff_231
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage77.coeff_232
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi19SevenEightCoeffStage77.coeff_233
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

end Cryptopals.SchoofPsi19SevenEightCoprime
