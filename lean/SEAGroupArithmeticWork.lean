import SEAGroupNormalizationWork

set_option autoImplicit false
set_option Elab.async false

/-! Generated paid affine calls and the actual signed binary loop. The
existing manual source semantics supplies values; explicit current-host
normalization/inverse fees are composed through every visited group call. -/
namespace Cryptopals.SEAGroupArithmeticWork

open AffinePointArithmetic

structure Report (α : Type*) where
  value : α
  work : Nat

def naturalExtra (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (scalar : Nat)
    (accumulator addend : (curve (a : ZMod p) (b : ZMod p)).Point) : Nat :=
  if _zero : scalar = 0 then 1 else
    let odd := scalar % 2 = 1
    let updated := if odd then accumulator + addend else accumulator
    (if odd then SEAGroupNormalizationWork.addition csharp p a (b : ZMod p) accumulator addend else 0) +
      SEAGroupNormalizationWork.addition csharp p a (b : ZMod p) addend addend +
      naturalExtra csharp p a b (scalar / 2) updated (addend + addend) + 1
termination_by scalar
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem natural_extra_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (aBound : |a| ≤ p)
    (scalar : Nat) (accumulator addend : (curve (a : ZMod p) (b : ZMod p)).Point) :
    naturalExtra csharp p a b scalar accumulator addend ≤
      scalar.size * (2 * SEAGroupNormalizationWork.additionBudget p + 1) + 1 := by
  induction scalar using Nat.strong_induction_on generalizing accumulator addend with
  | h scalar ih =>
      rw [naturalExtra]
      split
      · rename_i zero; simp only [zero, Nat.size_zero, Nat.zero_mul, Nat.zero_add]; exact Nat.le_refl _
      · rename_i nonzero
        have half := AffineScalarWork.halved_size scalar nonzero
        have later := ih (scalar / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))
          (if scalar % 2 = 1 then accumulator + addend else accumulator) (addend + addend)
        have selected : (if scalar % 2 = 1 then SEAGroupNormalizationWork.addition csharp p a (b : ZMod p) accumulator addend else 0) ≤
            SEAGroupNormalizationWork.additionBudget p := by
          split
          · exact SEAGroupNormalizationWork.addition_complete_cost csharp p a (b : ZMod p) aBound accumulator addend
          · exact Nat.zero_le _
        have doubled := SEAGroupNormalizationWork.addition_complete_cost csharp p a (b : ZMod p) aBound addend addend
        dsimp only
        rw [← half]
        simp only [Nat.add_mul, Nat.one_mul]
        omega

def scale (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) : Report (curve (a : ZMod p) (b : ZMod p)).Point :=
  ⟨scalar • point, AffineMembershipWork.validatedScalar p a b point scalar +
    SEAGroupNormalizationWork.membership csharp p a b point +
    (if scalar < 0 then SEAGroupNormalizationWork.negation csharp p (a : ZMod p) (b : ZMod p) point +
      SEAGroupNormalizationWork.membership csharp p a b (-point) else 0) +
    naturalExtra csharp p a b scalar.natAbs 0 (if scalar < 0 then -point else point) + scalar.natAbs.size + 3⟩

def scaleBudget (p scalarBits : Nat) : Nat := AffineMembershipWork.validatedScalarBudget p.size scalarBits +
  2 * SEAGroupNormalizationWork.membershipBudget p + SEAGroupNormalizationWork.negationBudget p +
  scalarBits * (2 * SEAGroupNormalizationWork.additionBudget p + 1) + 1 + scalarBits + 3

theorem scale_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) :
    (scale csharp p a b point scalar).work ≤ scaleBudget p scalar.natAbs.size := by
  have aBound : |a| ≤ p := by rw [abs_of_nonneg aCanonical.1]; exact aCanonical.2.le
  have bBound : |b| ≤ p := by rw [abs_of_nonneg bCanonical.1]; exact bCanonical.2.le
  have core := AffineMembershipWork.validated_scalar_bound p a b p.size scalar (Nat.lt_size_self p) aBound bBound point
  have first := SEAGroupNormalizationWork.membership_complete_cost csharp p a b aCanonical bCanonical point
  have negative := SEAGroupNormalizationWork.negation_complete_cost csharp p (a : ZMod p) (b : ZMod p) point
  have second := SEAGroupNormalizationWork.membership_complete_cost csharp p a b aCanonical bCanonical (-point)
  have loop := natural_extra_cost csharp p a b aBound scalar.natAbs 0 (if scalar < 0 then -point else point)
  change _ ≤ _
  dsimp only [scale, scaleBudget]
  by_cases negativeScalar : scalar < 0
  · simp only [negativeScalar, ite_true] at loop ⊢
    omega
  · simp only [negativeScalar, ite_false] at loop ⊢
    omega

theorem scale_source (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) :
    AffineSignedValidation.sourceScalar p a b (AffineSignedValidation.pointCoordinates p point) scalar =
      .ok (AffineSignedValidation.pointCoordinates p (scale csharp p a b point scalar).value) :=
  AffineSignedValidation.source_scalar_exact p a b point scalar

def add (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (left right : (curve (a : ZMod p) (b : ZMod p)).Point) : Report (curve (a : ZMod p) (b : ZMod p)).Point :=
  ⟨left + right, AffineMembershipWork.validatedAddition p a b left right +
    SEAGroupNormalizationWork.membership csharp p a b left + SEAGroupNormalizationWork.membership csharp p a b right +
    SEAGroupNormalizationWork.membership csharp p a b (left + right) +
    SEAGroupNormalizationWork.addition csharp p a (b : ZMod p) left right + 6⟩

def additionBudget (p : Nat) : Nat := AffineMembershipWork.validatedAdditionBudget p.size +
  3 * SEAGroupNormalizationWork.membershipBudget p + SEAGroupNormalizationWork.additionBudget p + 6

theorem addition_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (left right : (curve (a : ZMod p) (b : ZMod p)).Point) : (add csharp p a b left right).work ≤ additionBudget p := by
  have aBound : |a| ≤ p := by rw [abs_of_nonneg aCanonical.1]; exact aCanonical.2.le
  have bBound : |b| ≤ p := by rw [abs_of_nonneg bCanonical.1]; exact bCanonical.2.le
  have core := AffineMembershipWork.validated_addition_bound p a b p.size (Nat.lt_size_self p) aBound bBound left right
  have first := SEAGroupNormalizationWork.membership_complete_cost csharp p a b aCanonical bCanonical left
  have second := SEAGroupNormalizationWork.membership_complete_cost csharp p a b aCanonical bCanonical right
  have result := SEAGroupNormalizationWork.membership_complete_cost csharp p a b aCanonical bCanonical (left + right)
  have normalize := SEAGroupNormalizationWork.addition_complete_cost csharp p a (b : ZMod p) aBound left right
  dsimp only [add, additionBudget]
  omega

theorem addition_source (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (left right : (curve (a : ZMod p) (b : ZMod p)).Point) :
    AffineSignedValidation.checkedAdd p a b (AffineSignedValidation.pointCoordinates p left) (AffineSignedValidation.pointCoordinates p right) =
      .ok (AffineSignedValidation.pointCoordinates p (add csharp p a b left right).value) :=
  AffineSignedValidation.checked_add_exact p a b left right

def negate (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) : Report (curve (a : ZMod p) (b : ZMod p)).Point :=
  ⟨-point, AffinePointWork.negation p (a : ZMod p) (b : ZMod p) point +
    SEAGroupNormalizationWork.negation csharp p (a : ZMod p) (b : ZMod p) point + 3⟩

def negationBudget (p : Nat) : Nat := AffinePointWork.negationBudget p.size + SEAGroupNormalizationWork.negationBudget p + 3

theorem negation_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) : (negate csharp p a b point).work ≤ negationBudget p := by
  have core := AffinePointWork.negation_bound p (a : ZMod p) (b : ZMod p) p.size (Nat.lt_size_self p) point
  have normalize := SEAGroupNormalizationWork.negation_complete_cost csharp p (a : ZMod p) (b : ZMod p) point
  dsimp only [negate, negationBudget]
  omega

theorem negation_source (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    AffineSignedValidation.negateCoordinates p (AffineSignedValidation.pointCoordinates p point) =
      AffineSignedValidation.pointCoordinates p (negate csharp p a b point).value :=
  AffineSignedValidation.negate_point p (a : ZMod p) (b : ZMod p) point

end Cryptopals.SEAGroupArithmeticWork
