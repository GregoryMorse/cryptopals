import SchoofPsi17ClassicalStep14Chunk7

namespace Cryptopals.SchoofPsi17ClassicalStep14

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0



theorem checked : denote nineCube =
    denote nineSquare * denote psi9 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 121
  · interval_cases n
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_0
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_1
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_2
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_3
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_4
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_5
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_6
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_7
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_8
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_9
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_10
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_11
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_12
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_13
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_14
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_15
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_16
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_17
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_18
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_19
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_20
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_21
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_22
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk0.coeff_23
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_24
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_25
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_26
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_27
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_28
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_29
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_30
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_31
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_32
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_33
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_34
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_35
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_36
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_37
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_38
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_39
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_40
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_41
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_42
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_43
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_44
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_45
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_46
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk1.coeff_47
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_48
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_49
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_50
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_51
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_52
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_53
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_54
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_55
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_56
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_57
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_58
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_59
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_60
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_61
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_62
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_63
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_64
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_65
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_66
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_67
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_68
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_69
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_70
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk2.coeff_71
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_72
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_73
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_74
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_75
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_76
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_77
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_78
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_79
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_80
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_81
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_82
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_83
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_84
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_85
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_86
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_87
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_88
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_89
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_90
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_91
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_92
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_93
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_94
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk3.coeff_95
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_96
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_97
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_98
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_99
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_100
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_101
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_102
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk4.coeff_103
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_104
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_105
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_106
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_107
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_108
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_109
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_110
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk5.coeff_111
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_112
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_113
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_114
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_115
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_116
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_117
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_118
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk6.coeff_119
    · exact Cryptopals.SchoofPsi17ClassicalStep14Chunk7.coeff_120
  · have outBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field nineCube) (by decide)
    have leftBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field nineSquare) (by decide)
    have rightBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field psi9) (by decide)
    simp only [castCoefficients_length] at outBound leftBound rightBound
    have lengths : nineCube.length = 121 ∧
        nineSquare.length = 81 ∧
        psi9.length = 41 := by decide
    rcases lengths with ⟨ho, hl, hr⟩
    rw [ho] at outBound
    rw [hl] at leftBound
    rw [hr] at rightBound
    change (denote nineCube).natDegree < 121 at outBound
    change (denote nineSquare).natDegree < 81 at leftBound
    change (denote psi9).natDegree < 41 at rightBound
    have prodBound := Polynomial.natDegree_mul_le
      (p := denote nineSquare) (q := denote psi9)
    have outZero : (denote nineCube).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    have prodZero : (denote nineSquare * denote psi9).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    rw [outZero, prodZero]

end Cryptopals.SchoofPsi17ClassicalStep14
