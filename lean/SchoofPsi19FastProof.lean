import SchoofPsi19FastModulus

namespace Cryptopals.SchoofPsi19FastProof

set_option maxRecDepth 8192
set_option maxHeartbeats 0

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofKaratsuba
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonInteger
open Cryptopals.SchoofNewtonInverse
open Cryptopals.SchoofPsi19FastModulus

abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable def polynomial : Polynomial (ZMod field) :=
  fromCoefficients (castCoefficients field modulus)

theorem modulus_length : modulus.length = 181 := by decide

theorem modulus_matches_published :
    modulus = normalizeIntegerCoefficients field
      (Cryptopals.SchoofPsi19PowerCompute.initial ++ [19])
      Cryptopals.SchoofPsi19PowerCompute.inverseLead := by
  decide +kernel

theorem degree : polynomial.natDegree = 180 := by
  have coeff180 : polynomial.coeff 180 = 1 := by
    simp [polynomial, fromCoefficients_coeff_in_range,
      castCoefficients, modulus]
  have degreeBound : polynomial.natDegree < 181 := by
    simpa [polynomial, castCoefficients_length, modulus_length] using
      fromCoefficients_natDegree_lt_length
        (castCoefficients field modulus) (by simp [castCoefficients_length, modulus_length])
  exact natDegree_eq_of_le_of_coeff_ne_zero
    (by omega) (by rw [coeff180]; exact one_ne_zero)

theorem monic : polynomial.Monic := by
  have coeff180 : polynomial.coeff 180 = 1 := by
    simp [polynomial, fromCoefficients_coeff_in_range,
      castCoefficients, modulus]
  simpa [Polynomial.Monic, Polynomial.leadingCoeff, degree] using coeff180

theorem reciprocal_correct :
    (X : Polynomial (ZMod field)) ^ 180 ∣
      1 - polynomial.reflect 180 *
        fromCoefficients (castCoefficients field inverse) := by
  let product := Cryptopals.SchoofKaratsuba.karatsuba modulus.reverse inverse
  have hPrefix :
      castCoefficients field (product.take 180) =
        (1 : ZMod field) :: List.replicate 179 0 := by
    decide +kernel
  have productPrefix :
      truncate 180 (fromCoefficients (castCoefficients field modulus.reverse) *
        fromCoefficients (castCoefficients field inverse)) = 1 := by
    rw [← cast_karatsuba_correct field modulus.reverse inverse,
      ← take_eq_truncate,
      ← castCoefficients_take, hPrefix]
    simp [fromCoefficients_cons, fromCoefficients_empty]
  have reflection :
      fromCoefficients (castCoefficients field modulus.reverse) =
        polynomial.reflect 180 := by
    rw [cast_reverse,
      reverse_eq_reflect (castCoefficients field modulus)
        (by simp [castCoefficients_length, modulus_length]),
      castCoefficients_length, modulus_length]
    rfl
  rw [← reflection]
  apply X_pow_dvd_iff.mpr
  intro index lower
  have h := congrArg (fun value : Polynomial (ZMod field) => value.coeff index)
    productPrefix
  rw [truncate_eq_lowCoefficients] at h
  simp only [lowCoefficients, ofFn_coeff_eq_val_of_lt _ lower] at h
  rw [coeff_sub, h]
  simp

theorem fastOutput_correct (values : List Int) (width : ℕ)
    (positive : 0 < width) (within : width ≤ 180)
    (sourceLength : values.length = 180 + width) :
    fromCoefficients (castCoefficients field
      (Cryptopals.SchoofNewtonOutput.fastOutput
        field 180 modulus values inverse)) =
      fromCoefficients (castCoefficients field values) %ₘ polynomial := by
  simpa only [degree] using
    (Cryptopals.SchoofNewtonOutput.fastOutput_eq_remainder
      field polynomial modulus values inverse width positive monic rfl
      (by simpa [degree] using sourceLength)
      (by simpa [degree] using
        (dvd_trans (pow_dvd_pow (X : Polynomial (ZMod field)) within)
          reciprocal_correct)))

def mulMod (left right : List Int) : List Int :=
  let values := Cryptopals.SchoofKaratsuba.karatsuba left right
  if values.length ≤ 180 then
    normalizeFieldArray field values
  else if values.length ≤ 360 then
    Cryptopals.SchoofNewtonOutput.fastOutput
      field 180 modulus values inverse
  else
    Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
      field Cryptopals.SchoofPsi19PowerCompute.initial 19
      Cryptopals.SchoofPsi19PowerCompute.inverseLead values

theorem mulMod_at_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List Int)
    (root : polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi19PowerCompute.denote hom x (mulMod left right) =
      Cryptopals.SchoofPsi19PowerCompute.denote hom x left *
        Cryptopals.SchoofPsi19PowerCompute.denote hom x right := by
  let values := Cryptopals.SchoofKaratsuba.karatsuba left right
  have product :
      fromCoefficients (castCoefficients field values) =
        fromCoefficients (castCoefficients field left) *
          fromCoefficients (castCoefficients field right) :=
    cast_karatsuba_correct field left right
  change (fromCoefficients (castCoefficients field (mulMod left right))).eval₂ hom x =
    (fromCoefficients (castCoefficients field left)).eval₂ hom x *
      (fromCoefficients (castCoefficients field right)).eval₂ hom x
  dsimp only [mulMod]
  split_ifs with low middle
  · rw [normalizeFieldArray_polynomial, product, Polynomial.eval₂_mul]
  · have notLow : ¬ values.length ≤ 180 := by
      simpa only [values] using low
    have boundValues : values.length ≤ 360 := by
      simpa only [values] using middle
    have high : 180 < values.length := by omega
    have widthPositive : 0 < values.length - 180 := by omega
    have widthBound : values.length - 180 ≤ 180 := by omega
    have sourceLength : values.length = 180 + (values.length - 180) := by omega
    rw [fastOutput_correct values (values.length - 180)
      widthPositive widthBound sourceLength,
      Polynomial.eval₂_modByMonic_eq_self_of_root root,
      product, Polynomial.eval₂_mul]
  · have publishedRoot :
        (fromCoefficients (castCoefficients field
          (normalizeIntegerCoefficients field
            (Cryptopals.SchoofPsi19PowerCompute.initial ++ [19])
            Cryptopals.SchoofPsi19PowerCompute.inverseLead))).eval₂ hom x = 0 := by
      change (fromCoefficients (castCoefficients field modulus)).eval₂ hom x = 0 at root
      rwa [modulus_matches_published] at root
    rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
      field hom Cryptopals.SchoofPsi19PowerCompute.initial _ 19
      Cryptopals.SchoofPsi19PowerCompute.inverseLead x
      Cryptopals.SchoofPsi19PowerCompute.inverse_lead_mod_field publishedRoot,
      product, Polynomial.eval₂_mul]

end Cryptopals.SchoofPsi19FastProof
