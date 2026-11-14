import CurveAtkinDegreeInputPrices
import SEAAtkinCandidatePublicWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete signed-candidate traversal prices under original level and
order envelopes. Raw discriminants, Euler/Legendre work, companion guards,
matrix powers, proper-order rejection and all copied candidates stay paid. -/
namespace Cryptopals.CurveAtkinCandidateInputPrices

theorem normalize_mono (p bits modulusCap bitsCap : Nat) (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) :
    SEAFieldScalarWork.normalizeBudget p bits ≤ SEAFieldScalarWork.normalizeBudget modulusCap bitsCap := by
  have indices := Nat.size_le_size modulus
  unfold SEAFieldScalarWork.normalizeBudget
  gcongr

theorem field_power_mono (p bits exponent modulusCap bitsCap exponentCap : Nat)
    (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) (steps : exponent ≤ exponentCap) :
    SEAFieldPowerWork.budget p bits exponent ≤ SEAFieldPowerWork.budget modulusCap bitsCap exponentCap := by
  have indices := Nat.size_le_size modulus
  have control := CurveResiduePolynomialPrices.binary_control_mono exponent exponentCap steps
  have normalized := normalize_mono p bits modulusCap bitsCap modulus height
  unfold SEAFieldPowerWork.budget SEAFieldPowerWork.unitBudget SEAFieldPowerWork.prepareBudget
  gcongr

theorem discriminant_mono (bits cap : Nat) (height : bits ≤ cap) :
    SEAAtkinCandidateDiscriminantWork.budget bits ≤ SEAAtkinCandidateDiscriminantWork.budget cap := by
  unfold SEAAtkinCandidateDiscriminantWork.budget SEAAtkinCandidateDiscriminantWork.height
  gcongr

theorem legendre_mono (ell bits level bitsCap : Nat) (selected : ell ≤ level) (height : bits ≤ bitsCap) :
    SEAAtkinCandidateLegendreWork.budget ell bits ≤ SEAAtkinCandidateLegendreWork.budget level bitsCap := by
  have indices := Nat.size_le_size selected
  have powered := field_power_mono ell bits ell.size level bitsCap level.size selected height indices
  unfold SEAAtkinCandidateLegendreWork.budget SEAModularRootPowerWork.legendreControlBudget SEAModularRootPowerWork.controlUnit
  gcongr

theorem matrix_mono (p bits modulusCap bitsCap : Nat) (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) :
    SEAAtkinMatrixWork.budget p bits ≤ SEAAtkinMatrixWork.budget modulusCap bitsCap := by
  have indices := Nat.size_le_size modulus
  have normalized := normalize_mono p (2*bits+1) modulusCap (2*bitsCap+1) modulus (by omega)
  unfold SEAAtkinMatrixWork.budget SEAAtkinMatrixWork.cellBudget
  gcongr

theorem matrix_power_mono (p bits exponent modulusCap bitsCap exponentCap : Nat)
    (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) (steps : exponent ≤ exponentCap) :
    SEAAtkinMatrixPowerWork.budget p bits exponent ≤ SEAAtkinMatrixPowerWork.budget modulusCap bitsCap exponentCap := by
  have envelope : SEAAtkinMatrixPowerWork.height p bits ≤ SEAAtkinMatrixPowerWork.height modulusCap bitsCap :=
    max_le_max height (max_le_max (Nat.size_le_size modulus) (Nat.le_refl _))
  have multiplied := matrix_mono p _ modulusCap _ modulus envelope
  have control := CurveResiduePolynomialPrices.binary_control_mono exponent exponentCap steps
  unfold SEAAtkinMatrixPowerWork.budget SEAShortBinaryPowerWork.budget SEAShortBinaryPowerWork.bitBudget
  gcongr

theorem scalar_mono (p bits exponent modulusCap bitsCap exponentCap : Nat)
    (modulus : p ≤ modulusCap) (height : bits ≤ bitsCap) (steps : exponent ≤ exponentCap) :
    SEAAtkinScalarPowerWork.budget p bits exponent ≤ SEAAtkinScalarPowerWork.budget modulusCap bitsCap exponentCap := by
  have indices := Nat.size_le_size modulus
  have powered := matrix_power_mono p bits exponent modulusCap bitsCap exponentCap modulus height steps
  unfold SEAAtkinScalarPowerWork.budget SEAAtkinMatrixGuardWork.scalarBudget
  gcongr

theorem companion_mono (p determinant trace modulusCap determinantCap traceCap : Nat)
    (modulus : p ≤ modulusCap) (det : determinant ≤ determinantCap) (tr : trace ≤ traceCap) :
    SEAAtkinMatrixGuardWork.companionBudget p determinant trace ≤
      SEAAtkinMatrixGuardWork.companionBudget modulusCap determinantCap traceCap := by
  have envelope : SEAAtkinMatrixGuardWork.companionHeight p determinant trace ≤
      SEAAtkinMatrixGuardWork.companionHeight modulusCap determinantCap traceCap :=
    max_le_max det (max_le_max tr (max_le_max (Nat.size_le_size modulus) (Nat.le_refl _)))
  have normalized := normalize_mono p determinant modulusCap determinantCap modulus det
  unfold SEAAtkinMatrixGuardWork.companionBudget
  gcongr

theorem proper_control_mono (order cap : Nat) (within : order ≤ cap) :
    SEAAtkinCandidateProperWork.controlBudget order ≤ SEAAtkinCandidateProperWork.controlBudget cap := by
  have indices := Nat.size_le_size within
  have indexBits := Nat.size_le_size indices
  unfold SEAAtkinCandidateProperWork.controlBudget SEAAtkinCandidateProperWork.controlHeight
  gcongr

theorem proper_mono (ell order level orderCap : Nat) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidateProperWork.unitBudget ell order ≤ SEAAtkinCandidateProperWork.unitBudget level orderCap := by
  have powered := scalar_mono ell ell.size order.size level level.size orderCap.size selected (Nat.size_le_size selected) (Nat.size_le_size orders)
  have control := proper_control_mono order orderCap orders
  unfold SEAAtkinCandidateProperWork.unitBudget
  omega

theorem row_mono (ell order level orderCap : Nat) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidateRowWork.budget ell order ≤ SEAAtkinCandidateRowWork.budget level orderCap := by
  have indices := Nat.size_le_size selected
  have orderBits := Nat.size_le_size orders
  have discriminant := discriminant_mono ell.size level.size indices
  have heights : SEAAtkinCandidateDiscriminantWork.height ell.size ≤ SEAAtkinCandidateDiscriminantWork.height level.size := by
    unfold SEAAtkinCandidateDiscriminantWork.height
    omega
  have legendre := legendre_mono ell _ level _ selected heights
  have companion := companion_mono ell ell.size ell.size level level.size level.size selected indices indices
  have powered := scalar_mono ell ell.size order.size level level.size orderCap.size selected indices orderBits
  have proper := proper_mono ell order level orderCap selected orders
  have properTotal := Nat.mul_le_mul orderBits proper
  unfold SEAAtkinCandidateRowWork.budget
  omega

theorem unit_mono (ell order level orderCap : Nat) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidateTraversalWork.unitBudget ell order ≤ SEAAtkinCandidateTraversalWork.unitBudget level orderCap := by
  have indices := Nat.size_le_size selected
  have row := row_mono ell order level orderCap selected orders
  unfold SEAAtkinCandidateTraversalWork.unitBudget SEAAtkinCandidateTraversalWork.controlBudget
  gcongr

theorem header_mono (ell order level orderCap : Nat) (determinant : Int) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidateHeaderWork.budget ell order determinant ≤ SEAAtkinCandidateHeaderWork.budget level orderCap determinant := by
  have trial := CurveGeneratorOriginalBounds.trial_mono ell level selected
  have indices := Nat.size_le_size selected
  have next := Nat.size_le_size (show ell+1 ≤ level+1 by omega)
  have orderBits := Nat.size_le_size orders
  unfold SEAAtkinCandidateHeaderWork.budget SEAAtkinCandidateHeaderWork.height
  gcongr

theorem ready_mono (ell order level orderCap : Nat) (determinant : Int) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidatePublicWork.readyBudget ell determinant order ≤ SEAAtkinCandidatePublicWork.readyBudget level determinant orderCap := by
  have normalized := normalize_mono ell determinant.natAbs.size level determinant.natAbs.size selected (Nat.le_refl _)
  have factored := CurveAtkinDegreeInputPrices.divisor_mono order orderCap orders
  have unit := unit_mono ell order level orderCap selected orders
  have indices := Nat.size_le_size selected
  unfold SEAAtkinCandidatePublicWork.readyBudget
  gcongr

theorem budget_mono (ell order level orderCap : Nat) (determinant : Int) (selected : ell ≤ level) (orders : order ≤ orderCap) :
    SEAAtkinCandidatePublicWork.budget ell determinant order ≤ SEAAtkinCandidatePublicWork.budget level determinant orderCap := by
  have header := header_mono ell order level orderCap determinant selected orders
  have ready := ready_mono ell order level orderCap determinant selected orders
  unfold SEAAtkinCandidatePublicWork.budget
  omega

theorem complete_cost (host : Bool) (ell order level orderCap : Nat) (determinant : Int)
    (selected : ell ≤ level) (orders : order ≤ orderCap) :
    (SEAAtkinCandidatePublicWork.compute host ell determinant order).work ≤
      SEAAtkinCandidatePublicWork.budget level determinant orderCap :=
  (SEAAtkinCandidatePublicWork.complete_cost host ell determinant order).trans
    (budget_mono ell order level orderCap determinant selected orders)

end Cryptopals.CurveAtkinCandidateInputPrices
