import SchoofPsi19SevenEightProductChunk6

/-! Link the proposed product to the checked classical source arrays. -/
namespace Cryptopals.SchoofPsi19SevenEightProduct

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : denote lowerProduct =
    denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8 := by
  apply Polynomial.ext
  intro n
  by_cases within : n < 55
  · interval_cases n
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_0
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_1
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_2
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_3
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_4
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_5
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_6
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk0.coeff_7
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_8
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_9
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_10
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_11
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_12
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_13
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_14
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk1.coeff_15
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_16
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_17
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_18
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_19
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_20
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_21
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_22
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk2.coeff_23
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_24
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_25
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_26
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_27
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_28
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_29
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_30
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk3.coeff_31
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_32
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_33
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_34
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_35
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_36
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_37
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_38
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk4.coeff_39
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_40
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_41
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_42
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_43
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_44
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_45
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_46
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk5.coeff_47
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_48
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_49
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_50
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_51
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_52
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_53
    · exact Cryptopals.SchoofPsi19SevenEightProductChunk6.coeff_54
  · have outBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field lowerProduct) (by decide)
    have leftBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi7PublishedData.coefficients) (by decide)
    have rightBound := fromCoefficients_natDegree_lt_length
      (castCoefficients field Cryptopals.SchoofPsi13ClassicalData.psi8) (by decide)
    simp only [castCoefficients_length] at outBound leftBound rightBound
    have lengths : lowerProduct.length = 55 ∧
        Cryptopals.SchoofPsi7PublishedData.coefficients.length = 25 ∧
        Cryptopals.SchoofPsi13ClassicalData.psi8.length = 31 := by decide
    rcases lengths with ⟨ho, hl, hr⟩
    rw [ho] at outBound
    rw [hl] at leftBound
    rw [hr] at rightBound
    change (denote lowerProduct).natDegree < 55 at outBound
    change (denote Cryptopals.SchoofPsi7PublishedData.coefficients).natDegree < 25 at leftBound
    change (denote Cryptopals.SchoofPsi13ClassicalData.psi8).natDegree < 31 at rightBound
    have productBound := Polynomial.natDegree_mul_le
      (p := denote Cryptopals.SchoofPsi7PublishedData.coefficients) (q := denote Cryptopals.SchoofPsi13ClassicalData.psi8)
    have outZero : (denote lowerProduct).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    have productZero :
        (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff n = 0 := by
      apply Polynomial.coeff_eq_zero_of_natDegree_lt
      omega
    rw [outZero, productZero]

end Cryptopals.SchoofPsi19SevenEightProduct
