import CurveDivisionInputPrices
import CurveGeneratorOriginalBounds
import SEAElkiesCheckedTail

set_option autoImplicit false
set_option Elab.async false

/-! Fresh membership and complete checked-tail bounds from original
curve inputs. The fresh division-polynomial factory is charged separately
from the quotient context; rejecting screens and missing eigenvalues do
not erase their reached work. -/
namespace Cryptopals.CurveMembershipTailInputPrices

theorem header_mono (p ell level : Nat) (selected : ell ≤ level) :
    SEAKernelHeaderWork.budget p ell ≤ SEAKernelHeaderWork.budget p level := by
  have trial := CurveGeneratorOriginalBounds.trial_mono ell level selected
  have indices := Nat.size_le_size selected
  unfold SEAKernelHeaderWork.budget SEAKernelHeaderWork.bits
  gcongr

theorem polynomial_mono (p bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SEAMembershipPolynomialWork.budget p bits width ≤ SEAMembershipPolynomialWork.budget p bitsCap widthCap := by
  have divided := CurveBezoutInputPrices.raw_division_mono p bits width bitsCap widthCap height length
  have product := CurveBezoutInputPrices.schoolbook_mono p (p.size+bits+1) width (p.size+bitsCap+1) widthCap (by omega) length
  have normalized := CurveDivisionInputPrices.normalize_mono p.size p.size width p.size p.size widthCap (Nat.le_refl _) (Nat.le_refl _) length
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono p.size width p.size widthCap (Nat.le_refl _) length
  have empty : SEAMembershipPolynomialWork.emptyBudget width ≤ SEAMembershipPolynomialWork.emptyBudget widthCap := by
    have indices := Nat.size_le_size length
    unfold SEAMembershipPolynomialWork.emptyBudget
    gcongr
  unfold SEAMembershipPolynomialWork.budget
  omega

def membershipWidth (level : Nat) : Nat := max (level+1) (level^2+1)

def membershipPrice (p height level : Nat) : Nat :=
  SEAKernelHeaderWork.budget p level+CurveDivisionInputPrices.freshPrice p.size height level+
    SEAMembershipPolynomialWork.budget p height (membershipWidth level)+6

theorem membership_bound (csharp : Bool) (p parameters bits length ell heightCap level : Nat)
    (parameterHeight : parameters ≤ heightCap) (height : bits ≤ heightCap)
    (width : length ≤ level+1) (selected : ell ≤ level) :
    SEAFreshMembershipWork.budget csharp p parameters bits length ell ≤ membershipPrice p heightCap level := by
  have header := header_mono p ell level selected
  have generated := CurveDivisionInputPrices.fresh_bound csharp p.size parameters ell p.size heightCap level
    (Nat.le_refl _) parameterHeight selected
  have degree : ell^2+1 ≤ level^2+1 := by gcongr
  have lengths : SEAFreshMembershipWork.width length ell ≤ membershipWidth level :=
    max_le_max width degree
  have checked := polynomial_mono p bits _ heightCap _ height lengths
  unfold SEAFreshMembershipWork.budget membershipPrice
  omega

theorem original_membership_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) (ell level : Nat)
    (width : low.length ≤ level) (selected : ell ≤ level) :
    let h := SEAElkiesOriginalImageInputs.height p a b low 1 none
    SEAFreshMembershipWork.budget csharp p h h (SEAKernelGcdRawFinish.kernel low).length ell ≤
      membershipPrice p (SEAElkiesKernelPriceInputs.parameterHeight p a b) level := by
  have height := SEAElkiesKernelPriceInputs.height_exact p (Fact.out : Nat.Prime p).pos a b low bounded
  apply membership_bound csharp p _ _ _ ell _ level height.le height.le _ selected
  unfold SEAKernelGcdRawFinish.kernel
  simpa only [List.length_append, List.length_singleton] using Nat.add_le_add_right width 1

def tailPrice (p : Nat) (a b : Int) (level : Nat) : Nat :=
  let h := SEAElkiesKernelPriceInputs.parameterHeight p a b
  let w := max 4 (level+1)
  CurveKernelScreenInputPrices.screenPrice p h w+SEABezoutUniformWork.budget p h w+
    CurveElkiesRetryInputPrices.initializedPrice p a b level+membershipPrice p h level+8

theorem tail_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (three : 3 ≤ ell) (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low p.size)
    (level : Nat) (width : low.length ≤ level) (selected : ell ≤ level) :
    SEAElkiesCheckedTail.budget csharp p a b ell low three positive ≤ tailPrice p a b level := by
  have screens := CurveKernelScreenInputPrices.original_screen_bound p a b low bounded level width
  have external := CurveBezoutInputPrices.original_bound p a b low bounded level width
  have retry := CurveElkiesRetryInputPrices.initialized_bound csharp p a b ell low three positive bounded level width selected
  have membership := original_membership_bound csharp p a b low bounded ell level width selected
  unfold SEAElkiesCheckedTail.budget tailPrice
  dsimp only at screens external retry membership ⊢
  omega

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (large : 3 < p) (three : 3 ≤ ell) (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low p.size)
    (level : Nat) (width : low.length ≤ level) (selected : ell ≤ level) :
    (SEAElkiesCheckedTail.compute csharp p a b ell low large three positive).cost ≤ tailPrice p a b level :=
  (SEAElkiesCheckedTail.complete_cost csharp p a b ell low large three positive).trans
    (tail_bound csharp p a b ell low three positive bounded level width selected)

end Cryptopals.CurveMembershipTailInputPrices
