import CurveGeneratorPreparationPrices

set_option autoImplicit false
set_option Elab.async false

/-! Full weighted power-sum preparation at original level envelopes.
Retained sequential powers are distinct from the binary j-basis powers.
Every weighted raw product, control index and normalization remains paid. -/
namespace Cryptopals.CurveGeneratorPowerSumPrices

open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorSeriesPrices CurveGeneratorPreparationPrices

def sequentialHeight (field precision input stages : Nat) : Nat := 1+stages*(input+precision.size)+field+1
def sequentialPrice (field precision input stages : Nat) : Nat :=
  precision+4+stages*(multiplyPrice field (sequentialHeight field precision input stages) input precision+3)

theorem sequential_height_bound (context : Context) (field precision input stage P I K : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hi : input ≤ I) (hk : stage ≤ K) :
    SEASeriesSequentialWork.bits context precision input stage ≤ sequentialHeight field P I K := by
  have precisionBits := Nat.size_le_size hp
  have product : stage*(input+precision.size) ≤ K*(I+P.size) := by gcongr
  have seed := seed_bound context field 1 1 modulus (Nat.le_refl _)
  unfold SEASeriesSequentialWork.bits sequentialHeight
  unfold seedCap at seed
  split <;> omega

theorem sequential_bound (context : Context) (field precision input stages P I K : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hi : input ≤ I) (hk : stages ≤ K) :
    SEASeriesSequentialWork.budget context precision input stages ≤ sequentialPrice field P I K := by
  have rows := sum_bound
    (fun i => SEASeriesMultiplyWork.budget context (SEASeriesSequentialWork.bits context precision input i) input precision+3)
    stages K (multiplyPrice field (sequentialHeight field P I K) I P+3) hk (by
      intro i member
      have height := sequential_height_bound context field precision input i P I K modulus hp hi (by omega)
      have product := multiply_bound context field _ _ _ _ _ _ modulus height hi hp
      omega)
  unfold SEASeriesSequentialWork.budget sequentialPrice
  omega

def firstHeight (field level verification : Nat) : Nat :=
  sequentialHeight field (expandedCap level verification) (unitSeed field level verification) (stagesCap level)
def secondHeight (field level verification : Nat) : Nat :=
  sequentialHeight field (precisionCap level verification) (reciprocalSeed field level verification) (stagesCap level)
def scalarHeight (field level : Nat) : Nat := powerCap field 1 level.size (12*stagesCap level)
def rowRaw (field level verification : Nat) : Nat :=
  level.size+firstHeight field level verification+scalarHeight field level+secondHeight field level verification+1
def rowWidth (field level verification : Nat) : Nat :=
  rowRaw field level verification+firstHeight field level verification+secondHeight field level verification+
    scalarHeight field level+level.size+1
def indexCap (level verification : Nat) : Nat :=
  expandedCap level verification+stagesCap level*level+precisionCap level verification+level+level+stagesCap level+1
def setupCap (level : Nat) : Nat := stagesCap level*level+level+stagesCap level+13
def setupPrice (level : Nat) : Nat := 4*(2*(setupCap level).size+1)^2+7
def weightedCellPrice (field level verification : Nat) : Nat :=
  9*(4*(indexCap level verification).size+1)^2+4*(2*rowWidth field level verification+1)^2+
    reductionPrice field (rowRaw field level verification)+3*rowWidth field level verification+14
def weightedPrice (field level verification : Nat) : Nat :=
  powerPrice field 1 level.size (12*stagesCap level)+setupPrice level+precisionCap level verification+8+
    precisionCap level verification*weightedCellPrice field level verification+(2*(precisionCap level verification).size+1)^2+1

theorem first_height_bound (context : Context) (field ell level verification stage : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification)
      (SEAEtaPowerSumsWork.unitBits context ell verification) stage ≤ firstHeight field level verification :=
  sequential_height_bound context field _ _ _ _ _ _ modulus (expanded_bound ell level verification positive within)
    (unit_seed_bound context field ell level verification modulus positive within) (reached.trans (stages_bound ell level within))

theorem second_height_bound (context : Context) (field ell level verification stage : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification)
      (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage ≤ secondHeight field level verification :=
  sequential_height_bound context field _ _ _ _ _ _ modulus (precision_bound ell level verification positive within)
    (reciprocal_seed_bound context field ell level verification modulus positive within) (reached.trans (stages_bound ell level within))

theorem scalar_height_bound (context : Context) (field ell level stage : Nat)
    (modulus : modulusBits context ≤ field) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaWeightedBounds.scalarBits context ell (SEAEtaParameters.sourceS ell) stage ≤ scalarHeight field level :=
  power_bound context field _ _ _ _ _ _ modulus (Nat.le_refl _) (Nat.size_le_size within) (exponent_bound ell level stage within reached)

theorem raw_height_bound (context : Context) (field ell level verification stage : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaWeightedBounds.rawBits context ell (SEAEtaParameters.sourceS ell) stage
      (SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification)
        (SEAEtaPowerSumsWork.unitBits context ell verification) stage)
      (SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification)
        (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage) ≤ rowRaw field level verification := by
  have first := first_height_bound context field ell level verification stage modulus positive within reached
  have second := second_height_bound context field ell level verification stage modulus positive within reached
  have scalar := scalar_height_bound context field ell level stage modulus within reached
  have levelBits := Nat.size_le_size within
  unfold SEAEtaWeightedBounds.rawBits rowRaw
  omega

theorem weighted_cell_bound (context : Context) (field ell level verification stage : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaWeightedWork.cellBudget context ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) stage
      (SEAEtaParameterBounds.precision ell verification)
      (SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification)
        (SEAEtaPowerSumsWork.unitBits context ell verification) stage)
      (SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification)
        (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage) ≤ weightedCellPrice field level verification := by
  have first := first_height_bound context field ell level verification stage modulus positive within reached
  have second := second_height_bound context field ell level verification stage modulus positive within reached
  have scalar := scalar_height_bound context field ell level stage modulus within reached
  have raw := raw_height_bound context field ell level verification stage modulus positive within reached
  have levelBits := Nat.size_le_size within
  have precision := precision_bound ell level verification positive within
  have expanded := expanded_bound ell level verification positive within
  change ell*SEAEtaParameterBounds.precision ell verification ≤ _ at expanded
  have pole := Nat.le_of_lt (pole_bound ell level positive within)
  have stageBound := reached.trans (stages_bound ell level within)
  have index : SEAEtaWeightedIndices.cap ell (SEAEtaParameters.sourceV ell) stage (SEAEtaParameterBounds.precision ell verification) ≤ indexCap level verification := by
    have product := Nat.mul_le_mul stageBound pole
    unfold SEAEtaWeightedIndices.cap indexCap
    omega
  have indexBits := Nat.size_le_size index
  have reduction := reduction_bound context field _ _ modulus raw
  have width : SEAEtaWeightedWork.width context ell (SEAEtaParameters.sourceS ell) stage
      (SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.unitBits context ell verification) stage)
      (SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage) ≤ rowWidth field level verification := by
    unfold SEAEtaWeightedWork.width rowWidth
    omega
  unfold SEAEtaWeightedWork.cellBudget SEAEtaWeightedWork.unit SEAEtaWeightedIndices.unit SEAEtaWeightedIndices.bits weightedCellPrice
  gcongr

theorem weighted_setup_bound (ell level stage : Nat) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaWeightedWork.setupCost ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) stage ≤ setupPrice level := by
  have pole := Nat.le_of_lt (pole_bound ell level positive within)
  have stageBound := reached.trans (stages_bound ell level within)
  have product := Nat.mul_le_mul stageBound pole
  have scale := scale_bound ell
  have first := charge_bound stage (SEAEtaParameters.sourceV ell) (setupCap level) (by unfold setupCap; omega) (by unfold setupCap; omega)
  have second := charge_bound (stage*SEAEtaParameters.sourceV ell) ell (setupCap level) (by unfold setupCap; omega) (by unfold setupCap; omega)
  have third := charge_bound (SEAEtaParameters.sourceS ell) stage (setupCap level) (by unfold setupCap; omega) (by unfold setupCap; omega)
  have fourth := charge_bound stage 0 (setupCap level) (by unfold setupCap; omega) (by omega)
  simp only [Nat.cast_zero] at fourth
  unfold SEAEtaWeightedWork.setupCost setupPrice
  omega

theorem weighted_bound (context : Context) (field ell level verification stage : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaWeightedWork.budget context ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) stage
      (SEAEtaParameterBounds.precision ell verification)
      (SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.unitBits context ell verification) stage)
      (SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage) ≤ weightedPrice field level verification := by
  have precision := precision_bound ell level verification positive within
  have power := power_entry_bound context field _ _ _ _ _ _ modulus (Nat.le_refl 1) (Nat.size_le_size within)
    (exponent_bound ell level stage within reached)
  have setup := weighted_setup_bound ell level stage positive within reached
  have cells := Nat.mul_le_mul precision (weighted_cell_bound context field ell level verification stage modulus positive within reached)
  have last := charge_bound (SEAEtaParameterBounds.precision ell verification) (SEAEtaParameterBounds.precision ell verification)
    (precisionCap level verification) precision precision
  unfold SEAEtaWeightedWork.budget weightedPrice
  omega

def parameterCap (level verification : Nat) : Nat :=
  12*(level+1)+expandedCap level verification+verification+precisionCap level verification+13
def parameterUnit (level verification : Nat) : Nat := (2*(parameterCap level verification).size+1)^2
def outerPrice (level : Nat) : Nat := 3*(2*(stagesCap level).size+1)^2+6
def powerSumPrice (field level verification : Nat) : Nat :=
  let P := precisionCap level verification
  let K := stagesCap level
  let U := parameterUnit level verification
  6+12*(5*U+8)+6*U+7+
    (level+7+(level+2)*(4*U+(parameterCap level verification).size+6)+U+1)+
    quotientPrice field level verification+
    sequentialPrice field (expandedCap level verification) (unitSeed field level verification) K+
    sequentialPrice field P (reciprocalSeed field level verification) K+P+4+
    K*(weightedPrice field level verification+outerPrice level)+6*(2*(level+2).size+1)^2+8+12

theorem parameter_cap_bound (ell level verification : Nat) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaParameterWork.cap ell verification ≤ parameterCap level verification := by
  have expanded := expanded_bound ell level verification positive within
  have precision := precision_bound ell level verification positive within
  unfold SEAEtaParameterWork.cap parameterCap
  omega

theorem outer_bound (ell level stage : Nat) (within : ell ≤ level) (reached : stage ≤ ell+1) :
    SEAEtaPowerSumsLoop.outerCost ell stage ≤ outerPrice level := by
  have first := charge_bound stage (ell+1) (stagesCap level) (reached.trans (stages_bound ell level within)) (stages_bound ell level within)
  have second := charge_bound stage 1 (stagesCap level) (reached.trans (stages_bound ell level within)) (by unfold stagesCap; omega)
  have third := charge_bound ell 1 (stagesCap level) (by unfold stagesCap; omega) (by unfold stagesCap; omega)
  simp only [Nat.cast_one] at second third
  unfold SEAEtaPowerSumsLoop.outerCost outerPrice
  omega

theorem power_sum_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaPowerSumsWork.budget context ell verification ≤ powerSumPrice field level verification := by
  have precision := precision_bound ell level verification positive within
  have expanded := expanded_bound ell level verification positive within
  have stages := stages_bound ell level within
  have paramBits := Nat.size_le_size (parameter_cap_bound ell level verification positive within)
  have parameter : SEAEtaParameterWork.unit ell verification ≤ parameterUnit level verification := by
    unfold SEAEtaParameterWork.unit SEAEtaParameterWork.bits parameterUnit
    gcongr
  have search : SEAEtaParameterWork.searchBudget ell verification ≤ 6+12*(5*parameterUnit level verification+8) := by
    unfold SEAEtaParameterWork.searchBudget
    omega
  have weights : SEAEtaParameterWork.weightsBudget ell verification ≤
      level+7+(level+2)*(4*parameterUnit level verification+(parameterCap level verification).size+6)+parameterUnit level verification+1 := by
    unfold SEAEtaParameterWork.weightsBudget SEAEtaParameterWork.bits
    gcongr
  have quotient := quotient_bound context field ell level verification modulus positive within
  have first := sequential_bound context field _ _ _ _ _ _ modulus expanded
    (unit_seed_bound context field ell level verification modulus positive within) stages
  have second := sequential_bound context field _ _ _ _ _ _ modulus precision
    (reciprocal_seed_bound context field ell level verification modulus positive within) stages
  have rows := sum_bound
    (fun i => SEAEtaWeightedWork.budget context ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) (i+1)
      (SEAEtaParameterBounds.precision ell verification)
      (SEAEtaPowerSumsLoop.firstBits context ell (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.unitBits context ell verification) (i+1))
      (SEAEtaPowerSumsLoop.secondBits context (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.reciprocalBits context ell verification) (i+1))+
        SEAEtaPowerSumsLoop.outerCost ell (i+1))
    (ell+1) (stagesCap level) (weightedPrice field level verification+outerPrice level) stages (by
      intro i member
      have reached : i+1 ≤ ell+1 := by omega
      have weighted := weighted_bound context field ell level verification (i+1) modulus positive within reached
      have outer := outer_bound ell level (i+1) within reached
      omega)
  have final : SEAEtaPowerSumsWork.finalControls ell ≤ 6*(2*(level+2).size+1)^2+8 := by
    have first := charge_bound ell 1 (level+2) (by omega) (by omega)
    have second := charge_bound ell 2 (level+2) (by omega) (by omega)
    have third := charge_bound (ell+2) (ell+1) (level+2) (by omega) (by omega)
    simp only [Nat.cast_one,Nat.cast_ofNat] at first second
    unfold SEAEtaPowerSumsWork.finalControls
    omega
  unfold SEAEtaPowerSumsWork.budget SEAEtaPowerSumsLoop.budget powerSumPrice
  dsimp only [SEAEtaParameterBounds.expanded] at first
  dsimp only
  omega

end Cryptopals.CurveGeneratorPowerSumPrices
