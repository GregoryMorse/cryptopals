import SchoofPsi19TenAltPhiCoeffStage0
import SchoofPsi19TenAltPhiCoeffStage1
import SchoofPsi19TenAltPhiCoeffStage2
import SchoofPsi19TenAltPhiCoeffStage3
import SchoofPsi19TenAltPhiCoeffStage4
import SchoofPsi19TenAltPhiCoeffStage5
import SchoofPsi19TenAltPhiCoeffStage6
import SchoofPsi19TenAltPhiCoeffStage7
import SchoofPsi19TenAltPhiCoeffStage8
import SchoofPsi19TenAltPhiCoeffStage9
import SchoofPsi19TenAltPhiCoeffStage10
import SchoofPsi19TenAltPhiCoeffStage11
import SchoofPsi19TenAltPhiCoeffStage12
import SchoofPsi19TenAltPhiCoeffStage13
import SchoofPsi19TenAltPhiCoeffStage14
import SchoofPsi19TenAltPhiCoeffStage15
import SchoofPsi19TenAltPhiCoeffStage16
import SchoofPsi19TenAltPhiCoeffStage17
import SchoofPsi19TenAltPhiCoeffStage18
import SchoofPsi19TenAltPhiCoeffStage19
import SchoofPsi19TenAltPhiCoeffStage20
import SchoofPsi19TenAltPhiCoeffStage21
import SchoofPsi19TenAltPhiCoeffStage22
import SchoofPsi19TenAltPhiCoeffStage23
import SchoofPsi19TenAltPhiCoeffStage24
import SchoofPsi19TenAltPhiCoeffStage25
import SchoofPsi19TenAltPhiCoeffStage26
import SchoofPsi19TenAltPhiCoeffStage27
import SchoofPsi19TenAltPhiCoeffStage28
import SchoofPsi19TenAltPhiCoeffStage29
import SchoofPsi19TenAltPhiCoeffStage30
import SchoofPsi19TenAltPhiCoeffStage31
import SchoofPsi19TenAltPhiCoeffStage32
import SchoofPsi19TenAltPhiCoeffStage33

namespace Cryptopals.SchoofPsi19TenAltPhiFinal

open Cryptopals.SchoofPsi19TenAltData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote phi10 =
    X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
      denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2) -
      denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients := by
  apply Polynomial.ext
  intro i
  by_cases within : i < 101
  · interval_cases i
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage0.coeff_0
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage0.coeff_1
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage0.coeff_2
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage1.coeff_3
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage1.coeff_4
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage1.coeff_5
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage2.coeff_6
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage2.coeff_7
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage2.coeff_8
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage3.coeff_9
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage3.coeff_10
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage3.coeff_11
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage4.coeff_12
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage4.coeff_13
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage4.coeff_14
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage5.coeff_15
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage5.coeff_16
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage5.coeff_17
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage6.coeff_18
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage6.coeff_19
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage6.coeff_20
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage7.coeff_21
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage7.coeff_22
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage7.coeff_23
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage8.coeff_24
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage8.coeff_25
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage8.coeff_26
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage9.coeff_27
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage9.coeff_28
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage9.coeff_29
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage10.coeff_30
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage10.coeff_31
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage10.coeff_32
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage11.coeff_33
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage11.coeff_34
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage11.coeff_35
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage12.coeff_36
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage12.coeff_37
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage12.coeff_38
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage13.coeff_39
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage13.coeff_40
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage13.coeff_41
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage14.coeff_42
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage14.coeff_43
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage14.coeff_44
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage15.coeff_45
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage15.coeff_46
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage15.coeff_47
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage16.coeff_48
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage16.coeff_49
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage16.coeff_50
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage17.coeff_51
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage17.coeff_52
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage17.coeff_53
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage18.coeff_54
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage18.coeff_55
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage18.coeff_56
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage19.coeff_57
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage19.coeff_58
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage19.coeff_59
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage20.coeff_60
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage20.coeff_61
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage20.coeff_62
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage21.coeff_63
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage21.coeff_64
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage21.coeff_65
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage22.coeff_66
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage22.coeff_67
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage22.coeff_68
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage23.coeff_69
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage23.coeff_70
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage23.coeff_71
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage24.coeff_72
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage24.coeff_73
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage24.coeff_74
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage25.coeff_75
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage25.coeff_76
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage25.coeff_77
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage26.coeff_78
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage26.coeff_79
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage26.coeff_80
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage27.coeff_81
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage27.coeff_82
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage27.coeff_83
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage28.coeff_84
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage28.coeff_85
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage28.coeff_86
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage29.coeff_87
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage29.coeff_88
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage29.coeff_89
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage30.coeff_90
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage30.coeff_91
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage30.coeff_92
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage31.coeff_93
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage31.coeff_94
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage31.coeff_95
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage32.coeff_96
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage32.coeff_97
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage32.coeff_98
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage33.coeff_99
    · exact Cryptopals.SchoofPsi19TenAltPhiCoeffStage33.coeff_100
  · have phiBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field phi10) (by decide)
    have tenBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi19ClassicalData.tenSquare)
      (by decide)
    have twoBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
      (by decide)
    have nineBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi17ClassicalData.psi9)
      (by decide)
    have elevenBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi11PublishedData.coefficients)
      (by decide)
    simp only [castCoefficients_length] at phiBound tenBound
    simp only [castCoefficients_length] at twoBound nineBound elevenBound
    have lengths : phi10.length = 101 ∧
        Cryptopals.SchoofPsi19ClassicalData.tenSquare.length = 97 ∧
        Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2.length = 4 ∧
        Cryptopals.SchoofPsi17ClassicalData.psi9.length = 41 ∧
        Cryptopals.SchoofPsi11PublishedData.coefficients.length = 61 := by decide
    rcases lengths with ⟨hphi, hten, htwo, hnine, heleven⟩
    rw [hphi] at phiBound
    rw [hten] at tenBound
    rw [htwo] at twoBound
    rw [hnine] at nineBound
    rw [heleven] at elevenBound
    change (denote phi10).natDegree < 101 at phiBound
    change (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare).natDegree < 97
      at tenBound
    change (denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2).natDegree < 4
      at twoBound
    change (denote Cryptopals.SchoofPsi17ClassicalData.psi9).natDegree < 41
      at nineBound
    change (denote Cryptopals.SchoofPsi11PublishedData.coefficients).natDegree < 61
      at elevenBound
    have tenProductBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare)
      (q := denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
    have xBound : (X : Polynomial (ZMod field)).natDegree = 1 :=
      natDegree_X
    have xProductBound := Polynomial.natDegree_mul_le
      (p := (X : Polynomial (ZMod field)))
      (q := denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
        denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2)
    have nineProductBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi17ClassicalData.psi9)
      (q := denote Cryptopals.SchoofPsi11PublishedData.coefficients)
    have diffBound := Polynomial.natDegree_sub_le
      (X * (denote Cryptopals.SchoofPsi19ClassicalData.tenSquare *
        denote Cryptopals.SchoofPsi7PublishedRecurrenceData.psi2))
      (denote Cryptopals.SchoofPsi17ClassicalData.psi9 *
        denote Cryptopals.SchoofPsi11PublishedData.coefficients)
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by change (denote phi10).natDegree < 101 at phiBound; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt (by omega)]

theorem phi10_represents : denote phi10 = W.Φ (10 : ℤ) := by
  have h := checked
  rw [Cryptopals.SchoofPsi19ClassicalFinal.ten_square_represents,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.psi9_represents,
    Cryptopals.SchoofPsi11ClassicalFinal.published_psi11_represents_classical]
    at h
  have formula : W.Φ (10 : ℤ) =
      X * (W.preΨ (10 : ℤ) ^ 2 * W.Ψ₂Sq) -
        W.preΨ (9 : ℤ) * W.preΨ (11 : ℤ) := by
    simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
      show Even (10 : ℤ) by decide, ↓reduceIte, Int.reduceAdd,
      Int.reduceSub]
    ring
  rw [formula]
  convert h using 1

end Cryptopals.SchoofPsi19TenAltPhiFinal
