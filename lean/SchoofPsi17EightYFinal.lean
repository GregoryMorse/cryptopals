import SchoofPsi17EightYCoeffStage0
import SchoofPsi17EightYCoeffStage1
import SchoofPsi17EightYCoeffStage2
import SchoofPsi17EightYCoeffStage3
import SchoofPsi17EightYCoeffStage4
import SchoofPsi17EightYCoeffStage5
import SchoofPsi17EightYCoeffStage6
import SchoofPsi17EightYCoeffStage7
import SchoofPsi17EightYCoeffStage8
import SchoofPsi17EightYCoeffStage9
import SchoofPsi17EightYCoeffStage10
import SchoofPsi17EightYCoeffStage11
import SchoofPsi17EightYCoeffStage12
import SchoofPsi17EightYCoeffStage13
import SchoofPsi17EightYCoeffStage14
import SchoofPsi17EightYCoeffStage15
import SchoofPsi17EightYCoeffStage16
import SchoofPsi17EightYCoeffStage17
import SchoofPsi17EightYCoeffStage18
import SchoofPsi17EightYCoeffStage19
import SchoofPsi17EightYCoeffStage20
import SchoofPsi17EightYCoeffStage21
import SchoofPsi17EightYCoeffStage22
import SchoofPsi17EightYCoeffStage23
import SchoofPsi17EightYCoeffStage24
import SchoofPsi17EightYCoeffStage25
import SchoofPsi17EightYCoeffStage26
import SchoofPsi17EightYCoeffStage27
import SchoofPsi17EightYCoeffStage28
import SchoofPsi17EightYCoeffStage29
import SchoofPsi17EightYCoeffStage30
import SchoofPsi17EightYCoeffStage31
import SchoofPsi17EightYCoeffStage32

/-! Assemble all 97 checked Y8 coefficients. -/
namespace Cryptopals.SchoofPsi17EightYFinal

open Cryptopals.SchoofPsi17EightYData
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : Nat := 233970423115425145524320034830162017933

theorem target_natDegree_lt : target.natDegree < 97 := by
  have hm := fromCoefficients_natDegree_lt_length
    (castCoefficients field m) (by decide)
  have hx := fromCoefficients_natDegree_lt_length
    (castCoefficients field x4Y4Sq) (by decide)
  have hp := fromCoefficients_natDegree_lt_length
    (castCoefficients field sourcePhi8) (by decide)
  have hy := fromCoefficients_natDegree_lt_length
    (castCoefficients field y4Sq) (by decide)
  simp only [castCoefficients_length] at hm hx hp hy
  have lengths : m.length = 33 ∧ x4Y4Sq.length = 65 ∧
      sourcePhi8.length = 65 ∧ y4Sq.length = 49 := by decide
  rcases lengths with ⟨hmLen, hxLen, hpLen, hyLen⟩
  rw [hmLen] at hm
  rw [hxLen] at hx
  rw [hpLen] at hp
  rw [hyLen] at hy
  have h4 : (4 * denote x4Y4Sq : Polynomial (ZMod field)).natDegree ≤
      (denote x4Y4Sq).natDegree := by
    simpa only [Polynomial.C_ofNat] using
      (Polynomial.natDegree_C_mul_le (4 : ZMod field)
        (denote x4Y4Sq))
  have h8 : (8 * (denote y4Sq * denote y4Sq) :
      Polynomial (ZMod field)).natDegree ≤
      (denote y4Sq * denote y4Sq).natDegree := by
    simpa only [Polynomial.C_ofNat] using
      (Polynomial.natDegree_C_mul_le (8 : ZMod field)
        (denote y4Sq * denote y4Sq))
  have hdelta := Polynomial.natDegree_sub_le
    (4 * denote x4Y4Sq) (denote sourcePhi8)
  have hleft := Polynomial.natDegree_mul_le
    (p := denote m)
    (q := 4 * denote x4Y4Sq - denote sourcePhi8)
  have hySq := Polynomial.natDegree_mul_le
    (p := denote y4Sq) (q := denote y4Sq)
  have htarget := Polynomial.natDegree_sub_le
    (denote m * (4 * denote x4Y4Sq - denote sourcePhi8))
    (8 * (denote y4Sq * denote y4Sq))
  change (denote m).natDegree < 33 at hm
  change (denote x4Y4Sq).natDegree < 65 at hx
  change (denote sourcePhi8).natDegree < 65 at hp
  change (denote y4Sq).natDegree < 49 at hy
  unfold target
  omega

theorem sourceY8_natDegree_lt : (denote sourceY8).natDegree < 97 := by
  have h := fromCoefficients_natDegree_lt_length
    (castCoefficients field sourceY8) (by decide)
  simp only [castCoefficients_length] at h
  have length : sourceY8.length = 97 := by decide
  rw [length] at h
  exact h

theorem eighth_y_polynomial : target = denote sourceY8 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 97
  · interval_cases n
    · exact Cryptopals.SchoofPsi17EightYCoeffStage0.coeff_0
    · exact Cryptopals.SchoofPsi17EightYCoeffStage0.coeff_1
    · exact Cryptopals.SchoofPsi17EightYCoeffStage0.coeff_2
    · exact Cryptopals.SchoofPsi17EightYCoeffStage1.coeff_3
    · exact Cryptopals.SchoofPsi17EightYCoeffStage1.coeff_4
    · exact Cryptopals.SchoofPsi17EightYCoeffStage1.coeff_5
    · exact Cryptopals.SchoofPsi17EightYCoeffStage2.coeff_6
    · exact Cryptopals.SchoofPsi17EightYCoeffStage2.coeff_7
    · exact Cryptopals.SchoofPsi17EightYCoeffStage2.coeff_8
    · exact Cryptopals.SchoofPsi17EightYCoeffStage3.coeff_9
    · exact Cryptopals.SchoofPsi17EightYCoeffStage3.coeff_10
    · exact Cryptopals.SchoofPsi17EightYCoeffStage3.coeff_11
    · exact Cryptopals.SchoofPsi17EightYCoeffStage4.coeff_12
    · exact Cryptopals.SchoofPsi17EightYCoeffStage4.coeff_13
    · exact Cryptopals.SchoofPsi17EightYCoeffStage4.coeff_14
    · exact Cryptopals.SchoofPsi17EightYCoeffStage5.coeff_15
    · exact Cryptopals.SchoofPsi17EightYCoeffStage5.coeff_16
    · exact Cryptopals.SchoofPsi17EightYCoeffStage5.coeff_17
    · exact Cryptopals.SchoofPsi17EightYCoeffStage6.coeff_18
    · exact Cryptopals.SchoofPsi17EightYCoeffStage6.coeff_19
    · exact Cryptopals.SchoofPsi17EightYCoeffStage6.coeff_20
    · exact Cryptopals.SchoofPsi17EightYCoeffStage7.coeff_21
    · exact Cryptopals.SchoofPsi17EightYCoeffStage7.coeff_22
    · exact Cryptopals.SchoofPsi17EightYCoeffStage7.coeff_23
    · exact Cryptopals.SchoofPsi17EightYCoeffStage8.coeff_24
    · exact Cryptopals.SchoofPsi17EightYCoeffStage8.coeff_25
    · exact Cryptopals.SchoofPsi17EightYCoeffStage8.coeff_26
    · exact Cryptopals.SchoofPsi17EightYCoeffStage9.coeff_27
    · exact Cryptopals.SchoofPsi17EightYCoeffStage9.coeff_28
    · exact Cryptopals.SchoofPsi17EightYCoeffStage9.coeff_29
    · exact Cryptopals.SchoofPsi17EightYCoeffStage10.coeff_30
    · exact Cryptopals.SchoofPsi17EightYCoeffStage10.coeff_31
    · exact Cryptopals.SchoofPsi17EightYCoeffStage10.coeff_32
    · exact Cryptopals.SchoofPsi17EightYCoeffStage11.coeff_33
    · exact Cryptopals.SchoofPsi17EightYCoeffStage11.coeff_34
    · exact Cryptopals.SchoofPsi17EightYCoeffStage11.coeff_35
    · exact Cryptopals.SchoofPsi17EightYCoeffStage12.coeff_36
    · exact Cryptopals.SchoofPsi17EightYCoeffStage12.coeff_37
    · exact Cryptopals.SchoofPsi17EightYCoeffStage12.coeff_38
    · exact Cryptopals.SchoofPsi17EightYCoeffStage13.coeff_39
    · exact Cryptopals.SchoofPsi17EightYCoeffStage13.coeff_40
    · exact Cryptopals.SchoofPsi17EightYCoeffStage13.coeff_41
    · exact Cryptopals.SchoofPsi17EightYCoeffStage14.coeff_42
    · exact Cryptopals.SchoofPsi17EightYCoeffStage14.coeff_43
    · exact Cryptopals.SchoofPsi17EightYCoeffStage14.coeff_44
    · exact Cryptopals.SchoofPsi17EightYCoeffStage15.coeff_45
    · exact Cryptopals.SchoofPsi17EightYCoeffStage15.coeff_46
    · exact Cryptopals.SchoofPsi17EightYCoeffStage15.coeff_47
    · exact Cryptopals.SchoofPsi17EightYCoeffStage16.coeff_48
    · exact Cryptopals.SchoofPsi17EightYCoeffStage16.coeff_49
    · exact Cryptopals.SchoofPsi17EightYCoeffStage16.coeff_50
    · exact Cryptopals.SchoofPsi17EightYCoeffStage17.coeff_51
    · exact Cryptopals.SchoofPsi17EightYCoeffStage17.coeff_52
    · exact Cryptopals.SchoofPsi17EightYCoeffStage17.coeff_53
    · exact Cryptopals.SchoofPsi17EightYCoeffStage18.coeff_54
    · exact Cryptopals.SchoofPsi17EightYCoeffStage18.coeff_55
    · exact Cryptopals.SchoofPsi17EightYCoeffStage18.coeff_56
    · exact Cryptopals.SchoofPsi17EightYCoeffStage19.coeff_57
    · exact Cryptopals.SchoofPsi17EightYCoeffStage19.coeff_58
    · exact Cryptopals.SchoofPsi17EightYCoeffStage19.coeff_59
    · exact Cryptopals.SchoofPsi17EightYCoeffStage20.coeff_60
    · exact Cryptopals.SchoofPsi17EightYCoeffStage20.coeff_61
    · exact Cryptopals.SchoofPsi17EightYCoeffStage20.coeff_62
    · exact Cryptopals.SchoofPsi17EightYCoeffStage21.coeff_63
    · exact Cryptopals.SchoofPsi17EightYCoeffStage21.coeff_64
    · exact Cryptopals.SchoofPsi17EightYCoeffStage21.coeff_65
    · exact Cryptopals.SchoofPsi17EightYCoeffStage22.coeff_66
    · exact Cryptopals.SchoofPsi17EightYCoeffStage22.coeff_67
    · exact Cryptopals.SchoofPsi17EightYCoeffStage22.coeff_68
    · exact Cryptopals.SchoofPsi17EightYCoeffStage23.coeff_69
    · exact Cryptopals.SchoofPsi17EightYCoeffStage23.coeff_70
    · exact Cryptopals.SchoofPsi17EightYCoeffStage23.coeff_71
    · exact Cryptopals.SchoofPsi17EightYCoeffStage24.coeff_72
    · exact Cryptopals.SchoofPsi17EightYCoeffStage24.coeff_73
    · exact Cryptopals.SchoofPsi17EightYCoeffStage24.coeff_74
    · exact Cryptopals.SchoofPsi17EightYCoeffStage25.coeff_75
    · exact Cryptopals.SchoofPsi17EightYCoeffStage25.coeff_76
    · exact Cryptopals.SchoofPsi17EightYCoeffStage25.coeff_77
    · exact Cryptopals.SchoofPsi17EightYCoeffStage26.coeff_78
    · exact Cryptopals.SchoofPsi17EightYCoeffStage26.coeff_79
    · exact Cryptopals.SchoofPsi17EightYCoeffStage26.coeff_80
    · exact Cryptopals.SchoofPsi17EightYCoeffStage27.coeff_81
    · exact Cryptopals.SchoofPsi17EightYCoeffStage27.coeff_82
    · exact Cryptopals.SchoofPsi17EightYCoeffStage27.coeff_83
    · exact Cryptopals.SchoofPsi17EightYCoeffStage28.coeff_84
    · exact Cryptopals.SchoofPsi17EightYCoeffStage28.coeff_85
    · exact Cryptopals.SchoofPsi17EightYCoeffStage28.coeff_86
    · exact Cryptopals.SchoofPsi17EightYCoeffStage29.coeff_87
    · exact Cryptopals.SchoofPsi17EightYCoeffStage29.coeff_88
    · exact Cryptopals.SchoofPsi17EightYCoeffStage29.coeff_89
    · exact Cryptopals.SchoofPsi17EightYCoeffStage30.coeff_90
    · exact Cryptopals.SchoofPsi17EightYCoeffStage30.coeff_91
    · exact Cryptopals.SchoofPsi17EightYCoeffStage30.coeff_92
    · exact Cryptopals.SchoofPsi17EightYCoeffStage31.coeff_93
    · exact Cryptopals.SchoofPsi17EightYCoeffStage31.coeff_94
    · exact Cryptopals.SchoofPsi17EightYCoeffStage31.coeff_95
    · exact Cryptopals.SchoofPsi17EightYCoeffStage32.coeff_96
  · have outside : 97 ≤ n := by omega
    rw [Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := target_natDegree_lt; omega),
      Polynomial.coeff_eq_zero_of_natDegree_lt
      (by have h := sourceY8_natDegree_lt; omega)]

end Cryptopals.SchoofPsi17EightYFinal
