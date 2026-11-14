import CurveArithmeticScalarModel
import CurveArithmeticSubstitutionModel
import SEAGroupArithmeticWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete paid affine primitive families, including membership,
normalization, failed inverse checks, both signs and the terminal doubling.
Bit/count envelopes are mathematical inputs; native timing is separate. -/
namespace Cryptopals.CurveArithmeticGroupModel

open CurveArithmeticPowerModel CurveArithmeticSubstitutionModel

theorem membership_bound (bits size : Nat) (within : bits ≤ size) :
    AffineMembershipWork.membershipBudget bits ≤ 768*(size+1)^2 := by
  have bound : AffineMembershipWork.membershipBudget bits ≤
      (4*(2*size+1)^2+6)+9*(6*size+9)^2+1 := by
    unfold AffineMembershipWork.membershipBudget AffineMembershipWork.comparisonBudget
    gcongr
  nlinarith

theorem affine_addition_bound (bits size : Nat) (within : bits ≤ size) :
    AffineArithmeticWork.additionBudget bits ≤ 2048*(size+1)^3 := by
  have inverse := CurveArithmeticScalarModel.inverse_wrapper_bound bits size within
  have bound : AffineArithmeticWork.additionBudget bits ≤
      108*(size+1)^3+22*(6*size+9)^2+8*(size+1)+20 := by
    unfold AffineArithmeticWork.additionBudget
    gcongr
  nlinarith [Nat.zero_le (size^3)]

theorem affine_negation_bound (bits size : Nat) (within : bits ≤ size) :
    AffinePointWork.negationBudget bits ≤ 8*(size+1)^2 := by
  have bound : AffinePointWork.negationBudget bits ≤ (2*size+1)^2+size+3 := by
    unfold AffinePointWork.negationBudget
    gcongr
  nlinarith

theorem natural_scalar_bound (bits scalar size : Nat) (field : bits ≤ size) (power : scalar ≤ size) :
    AffineScalarWork.naturalBudget bits scalar ≤ 8192*(size+1)^4 := by
  have addition := affine_addition_bound bits size field
  have bound : AffineScalarWork.naturalBudget bits scalar ≤
      2*size*(2048*(size+1)^3)+3*size^2+11*size+1 := by
    unfold AffineScalarWork.naturalBudget
    gcongr
  nlinarith [Nat.zero_le (size^4)]

theorem signed_scalar_bound (bits scalar size : Nat) (field : bits ≤ size) (power : scalar ≤ size) :
    AffineScalarWork.signedBudget bits scalar ≤ 16384*(size+1)^4 := by
  have natural := natural_scalar_bound bits scalar size field power
  have negative := affine_negation_bound bits size field
  unfold AffineScalarWork.signedBudget
  nlinarith [Nat.zero_le (size^4)]

theorem validated_scalar_bound (bits scalar size : Nat) (field : bits ≤ size) (power : scalar ≤ size) :
    AffineMembershipWork.validatedScalarBudget bits scalar ≤ 32768*(size+1)^4 := by
  have membership := membership_bound bits size field
  have scalar := signed_scalar_bound bits scalar size field power
  unfold AffineMembershipWork.validatedScalarBudget
  nlinarith [Nat.zero_le (size^4)]

theorem validated_addition_bound (bits size : Nat) (within : bits ≤ size) :
    AffineMembershipWork.validatedAdditionBudget bits ≤ 8192*(size+1)^3 := by
  have membership := membership_bound bits size within
  have addition := affine_addition_bound bits size within
  unfold AffineMembershipWork.validatedAdditionBudget
  nlinarith [Nat.zero_le (size^3)]

theorem catalogue_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupNormalizationWork.catalogueBudget p ≤ 16384*(size+1)^2 := by
  have normalized : SEAFieldScalarWork.normalizeBudget p (3*p.size+4) ≤ 512*(size+1)^2 := by
    have bound : SEAFieldScalarWork.normalizeBudget p (3*p.size+4) ≤ 3*(2*((3*size+4)+size+1)+1)^2+5 := by
      unfold SEAFieldScalarWork.normalizeBudget
      gcongr
    nlinarith
  unfold SEAGroupNormalizationWork.catalogueBudget
  omega

theorem normalized_addition_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupNormalizationWork.additionBudget p ≤ 65536*(size+1)^3 := by
  let radius := 4*(size+1)
  have large : size ≤ radius := by dsimp only [radius]; omega
  have input : 3*p.size+4 ≤ radius := by dsimp only [radius]; omega
  have source := CurveArithmeticScalarModel.signed_inverse_bound p (3*p.size+4) radius (field.trans large) input
  have radiusBound : Bounded radius size 4 1 := by simp only [Bounded,price,pow_one,radius,le_refl]
  have inverse := rebase _ radius size 209 4 3 1 source radiusBound
  norm_num only [Bounded,price,Nat.reduceAdd,Nat.reducePow,Nat.reduceMul] at inverse
  have catalogue := catalogue_bound p size field
  unfold SEAGroupNormalizationWork.additionBudget
  nlinarith [Nat.zero_le (size^3)]

theorem normalized_membership_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupNormalizationWork.membershipBudget p ≤ 256*(size+1)^2 := by
  have bound : SEAGroupNormalizationWork.membershipBudget p ≤ 3*(2*((3*size+3)+size+1)+1)^2+5+2 := by
    unfold SEAGroupNormalizationWork.membershipBudget SEAFieldScalarWork.normalizeBudget
    gcongr
  nlinarith

theorem normalized_negation_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupNormalizationWork.negationBudget p ≤ 64*(size+1)^2 := by
  have normalized := CurveArithmeticScalarModel.normalization_bound p p.size size field field
  unfold SEAGroupNormalizationWork.negationBudget
  nlinarith

theorem group_addition_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupArithmeticWork.additionBudget p ≤ 131072*(size+1)^3 := by
  have core := validated_addition_bound p.size size field
  have membership := normalized_membership_bound p size field
  have normalized := normalized_addition_bound p size field
  unfold SEAGroupArithmeticWork.additionBudget
  nlinarith [Nat.zero_le (size^3)]

theorem group_negation_bound (p size : Nat) (field : p.size ≤ size) :
    SEAGroupArithmeticWork.negationBudget p ≤ 128*(size+1)^2 := by
  have core := affine_negation_bound p.size size field
  have normalized := normalized_negation_bound p size field
  unfold SEAGroupArithmeticWork.negationBudget
  nlinarith

theorem group_scalar_bound (p scalar size : Nat) (field : p.size ≤ size) (power : scalar ≤ size) :
    SEAGroupArithmeticWork.scaleBudget p scalar ≤ 262144*(size+1)^4 := by
  have core := validated_scalar_bound p.size scalar size field power
  have membership := normalized_membership_bound p size field
  have negation := normalized_negation_bound p size field
  have addition := normalized_addition_bound p size field
  have bound : SEAGroupArithmeticWork.scaleBudget p scalar ≤
      32768*(size+1)^4+2*(256*(size+1)^2)+64*(size+1)^2+
        size*(2*(65536*(size+1)^3)+1)+1+size+3 := by
    unfold SEAGroupArithmeticWork.scaleBudget
    gcongr
  nlinarith [Nat.zero_le (size^4)]

end Cryptopals.CurveArithmeticGroupModel
