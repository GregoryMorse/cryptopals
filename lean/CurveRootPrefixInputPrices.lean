import CurveSpecializationInputPrices
import CurveResiduePolynomialPrices
import SEAElkiesRootPrefixWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete original-input root-prefix price, including argument failure,
ordinary deferral and unsuccessful extraction. The field characteristic
and the raw signed curve coefficients stay in the public price. The
degree envelope is supplied by the actual selected auxiliary bound. -/
namespace Cryptopals.CurveRootPrefixInputPrices

open SEAEtaNewtonLayout

theorem header_mono (p ell level : Nat) (within : ell ≤ level) :
    SEAKernelHeaderWork.budget p ell ≤ SEAKernelHeaderWork.budget p level := by
  have trial := CurveGeneratorOriginalBounds.trial_mono ell level within
  have bits := Nat.size_le_size within
  unfold SEAKernelHeaderWork.budget SEAKernelHeaderWork.bits
  gcongr

theorem boundary_mono (p ell level : Nat) (within : ell ≤ level) :
    SEAElkiesParentBoundaryWork.budget p ell ≤ SEAElkiesParentBoundaryWork.budget p level := by
  have bits := Nat.size_le_size within
  unfold SEAElkiesParentBoundaryWork.budget SEAElkiesParentBoundaryWork.bits
  gcongr

theorem prelude_mono (p ell level : Nat) (a b : Int) (within : ell ≤ level) :
    SEAElkiesParentPreludeWork.budget p ell a b ≤ SEAElkiesParentPreludeWork.budget p level a b := by
  have header := header_mono p ell level within
  have boundary := boundary_mono p ell level within
  unfold SEAElkiesParentPreludeWork.budget
  omega

def relationPrefixPrice (csharp : Bool) (p level verification : Nat) [Fact (Nat.Prime p)] (a b : Int) : Nat :=
  SEAElkiesParentPreludeWork.budget p level a b+
    CurveSpecializationInputPrices.generatedPrice csharp p level verification p.size+4

theorem relation_prefix_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRelationPrefixWork.budget csharp p ell a b integerRelation verification route ≤
      relationPrefixPrice csharp p level verification a b := by
  have before := prelude_mono p ell level a b within
  have generated := CurveSpecializationInputPrices.budget_bound csharp p ell level verification p.size
    integerRelation route positive within
  unfold SEAElkiesRelationPrefixWork.budget relationPrefixPrice
  omega

def fixedPowerPrice (p level : Nat) : Nat := CurveResiduePolynomialPrices.powerPrice p.size (level+2) p.size+6

theorem fixed_power_bound (p ell level : Nat) (within : ell ≤ level) :
    SEAElkiesFixedPowerWork.budget p ell ≤ fixedPowerPrice p level := by
  have powered := CurveResiduePolynomialPrices.reference_power_bound p.size (ell+1) (ell+2) p.size
    p.size (level+2) p.size (Nat.le_refl _) (by omega) (by omega) (Nat.le_refl _)
  unfold SEAElkiesFixedPowerWork.budget fixedPowerPrice
  omega

def fixedDifferencePrice (p level : Nat) : Nat :=
  fixedPowerPrice p level+SEAElkiesFixedNegationWork.budget p+SEAElkiesFixedAddWork.budget p (level+2)+6

theorem fixed_difference_bound (p ell level : Nat) (within : ell ≤ level) :
    SEAElkiesFixedDifferenceWork.budget p ell ≤ fixedDifferencePrice p level := by
  have powered := fixed_power_bound p ell level within
  have added := CurveResiduePolynomialPrices.fixed_add_mono p (ell+2) (level+2) (by omega)
  unfold SEAElkiesFixedDifferenceWork.budget fixedDifferencePrice
  omega

def fixedRootPrice (p level : Nat) : Nat :=
  fixedDifferencePrice p level+SEAElkiesFixedGcdWork.budget p (level+2)+4

theorem fixed_root_bound (p ell level : Nat) (within : ell ≤ level) :
    SEAElkiesFixedRootWork.budget p ell ≤ fixedRootPrice p level := by
  have difference := fixed_difference_bound p ell level within
  have gcd := CurveResiduePolynomialPrices.fixed_gcd_mono p (ell+2) (level+2) (by omega)
  unfold SEAElkiesFixedRootWork.budget fixedRootPrice
  omega

def fixedPrefixPrice (csharp : Bool) (p level verification : Nat) [Fact (Nat.Prime p)] (a b : Int) : Nat :=
  relationPrefixPrice csharp p level verification a b+fixedRootPrice p level+4

theorem fixed_prefix_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesFixedPrefixWork.budget csharp p ell a b integerRelation verification route ≤
      fixedPrefixPrice csharp p level verification a b := by
  have before := relation_prefix_bound csharp p ell level verification a b integerRelation route positive within
  have fixed := fixed_root_bound p ell level within
  unfold SEAElkiesFixedPrefixWork.budget fixedPrefixPrice
  omega

noncomputable def rootPrefixPrice (csharp : Bool) (p level verification : Nat) [Fact (Nat.Prime p)] (a b : Int) : Nat :=
  fixedPrefixPrice csharp p level verification a b+SEAElkiesRootExtractionWork.budget csharp p (level+2)+4

theorem budget_bound (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    SEAElkiesRootPrefixWork.budget csharp p ell a b integerRelation verification route ≤
      rootPrefixPrice csharp p level verification a b := by
  have before := fixed_prefix_bound csharp p ell level verification a b integerRelation route positive within
  have extraction := CurveResiduePolynomialPrices.extraction_mono csharp p (ell+2) (level+2) (by omega)
  unfold SEAElkiesRootPrefixWork.budget rootPrefixPrice
  omega

theorem complete_cost (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (positive : 0 < ell) (within : ell ≤ level) :
    (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).work ≤
      rootPrefixPrice csharp p level verification a b :=
  (SEAElkiesRootPrefixWork.complete_cost csharp p ell a b integerRelation verification route).trans
    (budget_bound csharp p ell level verification a b integerRelation route positive within)

theorem returned_fixed_operands (csharp : Bool) (p ell level verification : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (route : Route) (within : ell ≤ level) (value : SEAElkiesRootPrefixWork.Value)
    (returned : (SEAElkiesRootPrefixWork.compute csharp p ell a b integerRelation verification route).result=some (some value)) :
    value.source.fixed.length ≤ level+2 ∧ SEASeriesReductionWork.Bounded value.source.fixed p.size := by
  have before := (SEAElkiesRootPrefixWork.returned_inputs csharp p ell a b integerRelation verification route value returned).1
  have bounds := SEAElkiesFixedPrefixMeaning.returned_array_bounds csharp p ell a b integerRelation verification route value.source before
  exact ⟨bounds.1.trans (by omega),bounds.2.2⟩

end Cryptopals.CurveRootPrefixInputPrices
