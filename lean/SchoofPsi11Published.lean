import SchoofPsi11CoeffStage0
import SchoofPsi11CoeffStage1
import SchoofPsi11CoeffStage2
import SchoofPsi11CoeffStage3
import SchoofPsi11CoeffStage4
import SchoofPsi11CoeffStage5
import SchoofPsi11CoeffStage6
import SchoofPsi11CoeffStage7
import SchoofPsi11CoeffStage8
import SchoofPsi11CoeffStage9
import SchoofPsi11CoeffStage10
import SchoofPsi11CoeffStage11
import SchoofPsi11CoeffStage12
import SchoofPsi11CoeffStage13
import SchoofPsi11CoeffStage14
import SchoofPsi11CoeffStage15
import SchoofPsi11CoeffStage16
import SchoofPsi11CoeffStage17
import SchoofPsi11CoeffStage18
import SchoofPsi11CoeffStage19
import SchoofPsi11CoeffStage20
import SchoofPsi11CoeffStage21
import SchoofPsi11CoeffStage22
import SchoofPsi11CoeffStage23
import SchoofPsi11CoeffStage24
import SchoofPsi11CoeffStage25
import SchoofPsi11CoeffStage26
import SchoofPsi11CoeffStage27
import SchoofPsi11CoeffStage28
import SchoofPsi11CoeffStage29
import SchoofPsi11CoeffStage30
import SchoofPsi11CoeffStage31
import SchoofPsi11CoeffStage32
import SchoofPsi11CoeffStage33
import SchoofPsi11CoeffStage34
import SchoofPsi11CoeffStage35
import SchoofPsi11CoeffStage36
import SchoofPsi11CoeffStage37
import SchoofPsi11CoeffStage38
import SchoofPsi11CoeffStage39

/-! Assemble the kernel-checked Ψ11 coefficient certificates into the
    published curve's polynomial Bézout identity. -/
namespace Cryptopals.SchoofPsi11Published

open Cryptopals.SchoofPsi11PublishedData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem polynomial_bezout : bezoutSum = 1 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 119
  · interval_cases n
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage0.coeff_0
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage0.coeff_1
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage0.coeff_2
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage1.coeff_3
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage1.coeff_4
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage1.coeff_5
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage2.coeff_6
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage2.coeff_7
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage2.coeff_8
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage3.coeff_9
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage3.coeff_10
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage3.coeff_11
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage4.coeff_12
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage4.coeff_13
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage4.coeff_14
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage5.coeff_15
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage5.coeff_16
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage5.coeff_17
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage6.coeff_18
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage6.coeff_19
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage6.coeff_20
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage7.coeff_21
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage7.coeff_22
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage7.coeff_23
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage8.coeff_24
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage8.coeff_25
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage8.coeff_26
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage9.coeff_27
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage9.coeff_28
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage9.coeff_29
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage10.coeff_30
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage10.coeff_31
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage10.coeff_32
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage11.coeff_33
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage11.coeff_34
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage11.coeff_35
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage12.coeff_36
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage12.coeff_37
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage12.coeff_38
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage13.coeff_39
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage13.coeff_40
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage13.coeff_41
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage14.coeff_42
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage14.coeff_43
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage14.coeff_44
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage15.coeff_45
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage15.coeff_46
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage15.coeff_47
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage16.coeff_48
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage16.coeff_49
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage16.coeff_50
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage17.coeff_51
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage17.coeff_52
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage17.coeff_53
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage18.coeff_54
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage18.coeff_55
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage18.coeff_56
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage19.coeff_57
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage19.coeff_58
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage19.coeff_59
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage20.coeff_60
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage20.coeff_61
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage20.coeff_62
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage21.coeff_63
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage21.coeff_64
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage21.coeff_65
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage22.coeff_66
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage22.coeff_67
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage22.coeff_68
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage23.coeff_69
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage23.coeff_70
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage23.coeff_71
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage24.coeff_72
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage24.coeff_73
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage24.coeff_74
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage25.coeff_75
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage25.coeff_76
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage25.coeff_77
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage26.coeff_78
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage26.coeff_79
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage26.coeff_80
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage27.coeff_81
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage27.coeff_82
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage27.coeff_83
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage28.coeff_84
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage28.coeff_85
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage28.coeff_86
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage29.coeff_87
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage29.coeff_88
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage29.coeff_89
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage30.coeff_90
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage30.coeff_91
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage30.coeff_92
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage31.coeff_93
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage31.coeff_94
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage31.coeff_95
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage32.coeff_96
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage32.coeff_97
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage32.coeff_98
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage33.coeff_99
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage33.coeff_100
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage33.coeff_101
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage34.coeff_102
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage34.coeff_103
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage34.coeff_104
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage35.coeff_105
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage35.coeff_106
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage35.coeff_107
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage36.coeff_108
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage36.coeff_109
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage36.coeff_110
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage37.coeff_111
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage37.coeff_112
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage37.coeff_113
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage38.coeff_114
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage38.coeff_115
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage38.coeff_116
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage39.coeff_117
    · simpa [Polynomial.coeff_one] using Cryptopals.SchoofPsi11CoeffStage39.coeff_118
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

end Cryptopals.SchoofPsi11Published
