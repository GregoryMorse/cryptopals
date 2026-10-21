import SchoofPsi19ClassicalStep4Chunk22

namespace Cryptopals.SchoofPsi19ClassicalStep4

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote right =
    denote rightCore * denote psi2Square := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 181
  · interval_cases n
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_0
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_1
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_2
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_3
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_4
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_5
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_6
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk0.coeff_7
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_8
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_9
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_10
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_11
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_12
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_13
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_14
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk1.coeff_15
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_16
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_17
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_18
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_19
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_20
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_21
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_22
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk2.coeff_23
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_24
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_25
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_26
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_27
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_28
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_29
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_30
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk3.coeff_31
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_32
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_33
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_34
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_35
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_36
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_37
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_38
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk4.coeff_39
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_40
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_41
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_42
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_43
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_44
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_45
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_46
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk5.coeff_47
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_48
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_49
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_50
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_51
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_52
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_53
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_54
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk6.coeff_55
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_56
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_57
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_58
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_59
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_60
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_61
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_62
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk7.coeff_63
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_64
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_65
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_66
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_67
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_68
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_69
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_70
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk8.coeff_71
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_72
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_73
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_74
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_75
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_76
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_77
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_78
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk9.coeff_79
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_80
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_81
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_82
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_83
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_84
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_85
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_86
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk10.coeff_87
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_88
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_89
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_90
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_91
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_92
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_93
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_94
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk11.coeff_95
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_96
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_97
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_98
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_99
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_100
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_101
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_102
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk12.coeff_103
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_104
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_105
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_106
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_107
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_108
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_109
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_110
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk13.coeff_111
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_112
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_113
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_114
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_115
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_116
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_117
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_118
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk14.coeff_119
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_120
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_121
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_122
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_123
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_124
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_125
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_126
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk15.coeff_127
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_128
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_129
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_130
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_131
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_132
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_133
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_134
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk16.coeff_135
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_136
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_137
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_138
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_139
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_140
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_141
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_142
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk17.coeff_143
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_144
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_145
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_146
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_147
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_148
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_149
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_150
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk18.coeff_151
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_152
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_153
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_154
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_155
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_156
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_157
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_158
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk19.coeff_159
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_160
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_161
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_162
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_163
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_164
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_165
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_166
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk20.coeff_167
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_168
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_169
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_170
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_171
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_172
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_173
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_174
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk21.coeff_175
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk22.coeff_176
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk22.coeff_177
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk22.coeff_178
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk22.coeff_179
    · exact Cryptopals.SchoofPsi19ClassicalStep4Chunk22.coeff_180
  · have outBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field right) (by decide)
    have leftBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field rightCore) (by decide)
    have rightBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field psi2Square) (by decide)
    simp only [castCoefficients_length] at outBound leftBound rightBound
    have lengths : right.length = 181 ∧
        rightCore.length = 175 ∧
        psi2Square.length = 7 := by decide
    rcases lengths with ⟨ho, hl, hr⟩
    rw [ho] at outBound
    rw [hl] at leftBound
    rw [hr] at rightBound
    change (denote right).natDegree < 181 at outBound
    change (denote rightCore).natDegree < 175 at leftBound
    change (denote psi2Square).natDegree < 7 at rightBound
    have productBound := Polynomial.natDegree_mul_le
      (p := denote rightCore) (q := denote psi2Square)
    have outZero : (denote right).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    have productZero : (denote rightCore * denote psi2Square).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    rw [outZero, productZero]

end Cryptopals.SchoofPsi19ClassicalStep4
