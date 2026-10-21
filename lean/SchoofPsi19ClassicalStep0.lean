import SchoofPsi19ClassicalStep0Chunk12

namespace Cryptopals.SchoofPsi19ClassicalStep0

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote tenSquare =
    denote psi10 * denote psi10 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 97
  · interval_cases n
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_0
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_1
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_2
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_3
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_4
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_5
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_6
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk0.coeff_7
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_8
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_9
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_10
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_11
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_12
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_13
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_14
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk1.coeff_15
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_16
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_17
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_18
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_19
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_20
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_21
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_22
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk2.coeff_23
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_24
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_25
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_26
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_27
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_28
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_29
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_30
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk3.coeff_31
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_32
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_33
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_34
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_35
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_36
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_37
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_38
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk4.coeff_39
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_40
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_41
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_42
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_43
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_44
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_45
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_46
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk5.coeff_47
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_48
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_49
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_50
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_51
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_52
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_53
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_54
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk6.coeff_55
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_56
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_57
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_58
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_59
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_60
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_61
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_62
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk7.coeff_63
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_64
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_65
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_66
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_67
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_68
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_69
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_70
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk8.coeff_71
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_72
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_73
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_74
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_75
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_76
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_77
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_78
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk9.coeff_79
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_80
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_81
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_82
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_83
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_84
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_85
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_86
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk10.coeff_87
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_88
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_89
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_90
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_91
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_92
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_93
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_94
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk11.coeff_95
    · exact Cryptopals.SchoofPsi19ClassicalStep0Chunk12.coeff_96
  · have outBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field tenSquare) (by decide)
    have leftBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field psi10) (by decide)
    have rightBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field psi10) (by decide)
    simp only [castCoefficients_length] at outBound leftBound rightBound
    have lengths : tenSquare.length = 97 ∧
        psi10.length = 49 ∧
        psi10.length = 49 := by decide
    rcases lengths with ⟨ho, hl, hr⟩
    rw [ho] at outBound
    rw [hl] at leftBound
    rw [hr] at rightBound
    change (denote tenSquare).natDegree < 97 at outBound
    change (denote psi10).natDegree < 49 at leftBound
    change (denote psi10).natDegree < 49 at rightBound
    have productBound := Polynomial.natDegree_mul_le
      (p := denote psi10) (q := denote psi10)
    have outZero : (denote tenSquare).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    have productZero : (denote psi10 * denote psi10).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    rw [outZero, productZero]

end Cryptopals.SchoofPsi19ClassicalStep0
