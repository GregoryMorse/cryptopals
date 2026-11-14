import CurveGeneratorSeriesPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete quotient/j-basis preparation prices from uniform original
level/precision/seed bounds. All preparation is paid once, including
constant-one guards, binary powers, retained copies and row controls. -/
namespace Cryptopals.CurveGeneratorPreparationPrices

open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorSeriesPrices

theorem charge_bound (a b cap : Nat) (ha : a ≤ cap) (hb : b ≤ cap) :
    SchoofCrtStepWork.charge a b ≤ (2*cap.size+1)^2 :=
  SchoofCrtStepWork.charge_bound a b cap.size
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size ha)
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hb)

theorem sum_bound (f : Nat → Nat) (count cap unit : Nat) (within : count ≤ cap)
    (bounded : ∀ i < count, f i ≤ unit) : (∑ i ∈ Finset.range count, f i) ≤ cap*unit := by
  have summed := Finset.sum_le_sum (fun i member => bounded i (Finset.mem_range.mp member))
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at summed
  exact summed.trans (Nat.mul_le_mul_right unit within)

def eulerPrice (precision : Nat) : Nat := precision+5+(precision+1)*SEAEtaEulerWork.visitBudget precision

theorem euler_bound (precision P : Nat) (positive : 0 < precision) (within : precision ≤ P) :
    SEAEtaEulerWork.budget precision ≤ eulerPrice P := by
  have rounds := (SEAEtaEulerBounds.rounds_bound precision positive).le.trans within
  have bits := Nat.size_le_size (show 10*precision+1 ≤ 10*P+1 by omega)
  have visit : SEAEtaEulerWork.visitBudget precision ≤ SEAEtaEulerWork.visitBudget P := by
    unfold SEAEtaEulerWork.visitBudget SEAEtaEulerWork.unit SEAEtaEulerBounds.bits
    gcongr
  have rows := Nat.mul_le_mul (Nat.add_le_add_right rounds 1) visit
  unfold SEAEtaEulerWork.budget eulerPrice
  omega

theorem e4_mono (precision P : Nat) (within : precision ≤ P) : SEAEtaE4Work.budget precision ≤ SEAEtaE4Work.budget P := by
  have cap : SEAEtaE4Values.cap precision ≤ SEAEtaE4Values.cap P := by unfold SEAEtaE4Values.cap; gcongr
  have capBits := Nat.size_le_size cap
  have precisionBits := Nat.size_le_size within
  have indexBits := Nat.size_le_size (show 2*precision+1 ≤ 2*P+1 by omega)
  unfold SEAEtaE4Work.budget SEAEtaE4Work.bodyBudget SEAEtaE4Work.rowBudget SEAEtaE4Work.unit
    SEAEtaE4Work.bits SEAEtaE4Work.scalarBits SEAEtaE4Work.indexBits
  gcongr

theorem substitution_mono (ell precision level P : Nat) (within : ell ≤ level) (fits : precision ≤ P) :
    SEAEtaSubstituteWork.budget ell precision 1 ≤ SEAEtaSubstituteWork.budget level P 1 := by
  have bits := Nat.size_le_size (show precision+ell+1 ≤ P+level+1 by omega)
  unfold SEAEtaSubstituteWork.budget SEAEtaSubstituteWork.visitBudget SEAEtaSubstituteWork.unit SEAEtaSubstituteWork.bits
  gcongr

def quotientPrice (field level verification : Nat) : Nat :=
  let P := precisionCap level verification
  let E := expandedCap level verification
  eulerPrice E+SEAEtaSubstituteWork.budget level E 1+inversePrice field 1 E+
    multiplyPrice field 1 (inverseSeed field level verification) E+
    powerPrice field E (quotientSeed field level verification) 24+P+11+
    inversePrice field (unitSeed field level verification) P

theorem quotient_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaQuotientWork.budget context ell (SEAEtaParameters.sourceS ell) (SEAEtaParameterBounds.precision ell verification) ≤
      quotientPrice field level verification := by
  have precision := precision_bound ell level verification positive within
  have expanded := expanded_bound ell level verification positive within
  change ell*SEAEtaParameterBounds.precision ell verification ≤ _ at expanded
  have euler := euler_bound _ _ (SEAEtaParameterBounds.expanded_positive ell verification positive) expanded
  have substitute := substitution_mono _ _ _ _ within expanded
  have firstInverse := inverse_price_bound context field _ _ _ _ modulus (Nat.le_refl 1) expanded
  have multiply := multiply_bound context field _ _ _ _ _ _ modulus (Nat.le_refl 1)
    (inverse_seed_bound context field ell level verification modulus positive within) expanded
  have power := power_entry_bound context field _ _ (2*SEAEtaParameters.sourceS ell) _ _ 24 modulus expanded
    (quotient_seed_bound context field ell level verification modulus positive within) (by have scale := scale_bound ell; omega)
  have secondInverse := inverse_price_bound context field _ _ _ _ modulus
    (unit_seed_bound context field ell level verification modulus positive within) precision
  unfold SEAEtaQuotientWork.budget quotientPrice
  dsimp only [SEAEtaParameterBounds.expanded,SEAEtaPowerSumsWork.unitBits] at euler secondInverse ⊢
  omega

def jUnitPrice (field level verification : Nat) : Nat :=
  let P := precisionCap level verification
  SEAEtaE4Work.budget P+eulerPrice P+powerPrice field P 1 24+
    powerPrice field P (SEAEtaE4Values.cap P).size 3+
    inversePrice field (etaSeed field level verification) P+
    multiplyPrice field (cubeSeed field level verification)
      (inverseCap field P (etaSeed field level verification)) P+7

theorem j_unit_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaJUnitWork.budget context (SEAEtaParameterBounds.precision ell verification) ≤ jUnitPrice field level verification := by
  have precision := precision_bound ell level verification positive within
  have e4 := e4_mono _ _ precision
  have euler := euler_bound _ _ (SEAEtaParameterBounds.precision_positive ell verification) precision
  have eta := power_entry_bound context field _ _ _ _ _ _ modulus precision (Nat.le_refl 1) (Nat.le_refl 24)
  have cap : SEAEtaE4Values.cap (SEAEtaParameterBounds.precision ell verification) ≤ SEAEtaE4Values.cap (precisionCap level verification) := by
    unfold SEAEtaE4Values.cap
    gcongr
  have cube := power_entry_bound context field _ _ _ _ _ _ modulus precision (Nat.size_le_size cap) (Nat.le_refl 3)
  have inverse := inverse_price_bound context field _ _ _ _ modulus
    (eta_seed_bound context field ell level verification modulus positive within) precision
  have inverted := inverse_bound context field _ _ _ _ modulus precision
    (eta_seed_bound context field ell level verification modulus positive within)
  have multiply := multiply_bound context field _ _ _ _ _ _ modulus
    (cube_seed_bound context field ell level verification modulus positive within) inverted precision
  unfold SEAEtaJUnitWork.budget jUnitPrice
  dsimp only [SEAEtaJUnitWork.inverseBits]
  omega

def basisControlPrice (level : Nat) : Nat := (2*(level+1).size+1)^2
def basisPrice (field level verification : Nat) : Nat :=
  jUnitPrice field level verification+level+8+
    (level+1)*(powerPrice field (precisionCap level verification) (jSeed field level verification) level+
      2*basisControlPrice level+4)+basisControlPrice level+1

theorem basis_control_bound (degree maxDegree level : Nat) (hd : degree ≤ maxDegree) (hm : maxDegree ≤ level) :
    SEAEtaJBasisWork.degreeControls degree maxDegree ≤ 2*basisControlPrice level+4 := by
  have first := charge_bound degree 1 (level+1) (by omega) (by omega)
  have second := charge_bound degree (maxDegree+1) (level+1) (by omega) (by omega)
  simp only [Nat.cast_one] at first
  unfold SEAEtaJBasisWork.degreeControls basisControlPrice
  omega

theorem basis_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaJBasisWork.budget context (SEAEtaParameterBounds.precision ell verification) (SEAEtaParameters.sourceV ell) ≤
      basisPrice field level verification := by
  have precision := precision_bound ell level verification positive within
  have pole := Nat.le_of_lt (pole_bound ell level positive within)
  have unit := j_unit_bound context field ell level verification modulus positive within
  have rows := sum_bound
    (fun degree => SEASeriesPowerWork.entryBudget context (SEAEtaParameterBounds.precision ell verification) degree
      (SEAEtaJUnitWork.outputBits context (SEAEtaParameterBounds.precision ell verification))+
      SEAEtaJBasisWork.degreeControls degree (SEAEtaParameters.sourceV ell))
    (SEAEtaParameters.sourceV ell+1) (level+1)
    (powerPrice field (precisionCap level verification) (jSeed field level verification) level+2*basisControlPrice level+4)
    (by omega) (by
      intro degree member
      have degreeBound : degree ≤ SEAEtaParameters.sourceV ell := by omega
      have power := power_entry_bound context field _ _ _ _ _ _ modulus precision
        (j_seed_bound context field ell level verification modulus positive within) (degreeBound.trans pole)
      have control := basis_control_bound degree _ level degreeBound pole
      omega)
  have last := charge_bound (SEAEtaParameters.sourceV ell+1) (SEAEtaParameters.sourceV ell+1) (level+1) (by omega) (by omega)
  unfold basisControlPrice at rows
  unfold SEAEtaJBasisWork.budget basisPrice basisControlPrice
  omega

end Cryptopals.CurveGeneratorPreparationPrices
