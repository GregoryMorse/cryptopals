import CurveGeneratorLayoutBounds

set_option autoImplicit false
set_option Elab.async false

/-! Original-parameter caps for the actual eta quotient, reciprocal,
weighted power sums and j-basis seeds. Bounds cover raw integer growth;
modular reduction is not used as a bound on its incoming operand. -/
namespace Cryptopals.CurveGeneratorSeedBounds

open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorLayoutBounds

def seedCap (field input : Nat) : Nat := input+field+1
def inverseCap (field capacity input : Nat) : Nat := (input+1)*capacity+1+field
def powerCap (field precision input exponent : Nat) : Nat :=
  2*exponent*(seedCap field input+precision.size)+seedCap field input

theorem output_bound (context : Context) (field input bound : Nat)
    (modulus : modulusBits context ≤ field) (within : input ≤ bound) : outputBits context input ≤ bound+field := by
  cases mode : context.modulus with
  | none => simp only [outputBits,mode]; omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [outputBits,mode]
      omega

theorem seed_bound (context : Context) (field input bound : Nat)
    (modulus : modulusBits context ≤ field) (within : input ≤ bound) : seedHeight context input ≤ seedCap field bound := by
  unfold seedHeight seedCap
  omega

theorem inverse_bound (context : Context) (field capacity input C I : Nat)
    (modulus : modulusBits context ≤ field) (hc : capacity ≤ C) (hi : input ≤ I) :
    SEASeriesInverseState.filledBits context capacity input ≤ inverseCap field C I := by
  cases mode : context.modulus with
  | none =>
      simp only [SEASeriesInverseState.filledBits,mode]
      have product := Nat.mul_le_mul (Nat.add_le_add_right hi 1) hc
      unfold inverseCap
      omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [SEASeriesInverseState.filledBits,mode]
      unfold inverseCap
      omega

theorem power_bound (context : Context) (field precision input exponent P I E : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hi : input ≤ I) (he : exponent ≤ E) :
    height context precision (seedHeight context input) exponent.size ≤ powerCap field P I E := by
  have seed := seed_bound context field input I modulus hi
  have precisionBits := Nat.size_le_size hp
  by_cases zero : exponent = 0
  · simp only [zero,Nat.size_zero,height]
    unfold powerCap
    omega
  · have growth := height_exponential_bound context precision (seedHeight context input) exponent.size (seed_bounds context input).2.2
    have binary := binary_power_bound exponent (by omega)
    have scaled := Nat.mul_le_mul_right (seedHeight context input+precision.size) binary
    have cap : 2*exponent*(seedHeight context input+precision.size) ≤ 2*E*(seedCap field I+P.size) := by gcongr
    unfold powerCap
    omega

theorem power_cap_mono (field p i e P I E : Nat) (hp : p ≤ P) (hi : i ≤ I) (he : e ≤ E) :
    powerCap field p i e ≤ powerCap field P I E := by
  have bits := Nat.size_le_size hp
  unfold powerCap seedCap
  gcongr

def inverseSeed (field level verification : Nat) : Nat := inverseCap field (expandedCap level verification) 1
def quotientSeed (field level verification : Nat) : Nat :=
  1+inverseSeed field level verification+(expandedCap level verification).size+field
def unitSeed (field level verification : Nat) : Nat :=
  powerCap field (expandedCap level verification) (quotientSeed field level verification) 24
def reciprocalSeed (field level verification : Nat) : Nat :=
  inverseCap field (precisionCap level verification) (unitSeed field level verification)
def sourceSlopeCap (field level verification : Nat) : Nat :=
  level.size+unitSeed field level verification+(expandedCap level verification).size+
    reciprocalSeed field level verification+(precisionCap level verification).size+
    24*(seedCap field level.size+1)+3

theorem inverse_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaQuotientBounds.inverseBits context ell (SEAEtaParameterBounds.precision ell verification) ≤ inverseSeed field level verification :=
  inverse_bound context field _ _ _ _ modulus (expanded_bound ell level verification positive within) (Nat.le_refl _)

theorem quotient_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaQuotientBounds.quotientBits context ell (SEAEtaParameterBounds.precision ell verification) ≤ quotientSeed field level verification := by
  have inverse := inverse_seed_bound context field ell level verification modulus positive within
  have expandedBits := Nat.size_le_size (expanded_bound ell level verification positive within)
  dsimp only [SEAEtaParameterBounds.expanded] at expandedBits
  have width : SEASeriesMultiplyWork.width 1
      (SEAEtaQuotientBounds.inverseBits context ell (SEAEtaParameterBounds.precision ell verification))
      (ell*SEAEtaParameterBounds.precision ell verification) ≤
      1+inverseSeed field level verification+(expandedCap level verification).size := by
    unfold SEASeriesMultiplyWork.width
    omega
  exact output_bound context field _ _ modulus width

theorem unit_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaPowerSumsWork.unitBits context ell verification ≤ unitSeed field level verification :=
  power_bound context field _ _ _ _ _ _ modulus (expanded_bound ell level verification positive within)
    (quotient_seed_bound context field ell level verification modulus positive within)
    (by have scale := scale_bound ell; omega)

theorem reciprocal_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaPowerSumsWork.reciprocalBits context ell verification ≤ reciprocalSeed field level verification :=
  inverse_bound context field _ _ _ _ modulus (precision_bound ell level verification positive within)
    (unit_seed_bound context field ell level verification modulus positive within)

theorem source_slope_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNewtonSourceInputs.sourceSlope context ell verification ≤ sourceSlopeCap field level verification := by
  have unit := unit_seed_bound context field ell level verification modulus positive within
  have reciprocal := reciprocal_seed_bound context field ell level verification modulus positive within
  have levelBits := Nat.size_le_size within
  have expandedBits := Nat.size_le_size (expanded_bound ell level verification positive within)
  dsimp only [SEAEtaParameterBounds.expanded] at expandedBits
  have precisionBits := Nat.size_le_size (precision_bound ell level verification positive within)
  have seed := seed_bound context field ell.size level.size modulus levelBits
  have scale : 2*SEAEtaParameters.sourceS ell ≤ 24 := by have bound := scale_bound ell; omega
  unfold SEAEtaNewtonSourceInputs.sourceSlope SEAEtaPowerSumsBounds.integerSlope sourceSlopeCap
  gcongr

def etaSeed (field level verification : Nat) : Nat := powerCap field (precisionCap level verification) 1 24
def cubeSeed (field level verification : Nat) : Nat :=
  powerCap field (precisionCap level verification) (SEAEtaE4Values.cap (precisionCap level verification)).size 3
def jSeed (field level verification : Nat) : Nat :=
  cubeSeed field level verification+inverseCap field (precisionCap level verification) (etaSeed field level verification)+
    (precisionCap level verification).size+field
def basisSeed (field level verification : Nat) : Nat :=
  seedCap field (jSeed field level verification)+
    2*level*(seedCap field (jSeed field level verification)+(precisionCap level verification).size)
def polynomialSlopeCap (field level verification : Nat) : Nat :=
  sourceSlopeCap field level verification+basisSeed field level verification+1

theorem eta_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaJUnitWork.etaBits context (SEAEtaParameterBounds.precision ell verification) ≤ etaSeed field level verification :=
  power_bound context field _ _ _ _ _ _ modulus (precision_bound ell level verification positive within) (Nat.le_refl _) (Nat.le_refl _)

theorem cube_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaJUnitWork.cubeBits context (SEAEtaParameterBounds.precision ell verification) ≤ cubeSeed field level verification := by
  have precision := precision_bound ell level verification positive within
  have e4 : SEAEtaE4Values.cap (SEAEtaParameterBounds.precision ell verification) ≤ SEAEtaE4Values.cap (precisionCap level verification) := by
    unfold SEAEtaE4Values.cap
    gcongr
  exact power_bound context field _ _ _ _ _ _ modulus precision (Nat.size_le_size e4) (Nat.le_refl _)

theorem j_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaJUnitWork.outputBits context (SEAEtaParameterBounds.precision ell verification) ≤ jSeed field level verification := by
  have cube := cube_seed_bound context field ell level verification modulus positive within
  have inverse := inverse_bound context field _ _ _ _ modulus (precision_bound ell level verification positive within)
    (eta_seed_bound context field ell level verification modulus positive within)
  have precisionBits := Nat.size_le_size (precision_bound ell level verification positive within)
  have width : SEASeriesMultiplyWork.width
      (SEAEtaJUnitWork.cubeBits context (SEAEtaParameterBounds.precision ell verification))
      (SEAEtaJUnitWork.inverseBits context (SEAEtaParameterBounds.precision ell verification))
      (SEAEtaParameterBounds.precision ell verification) ≤
      cubeSeed field level verification+inverseCap field (precisionCap level verification) (etaSeed field level verification)+
        (precisionCap level verification).size := by
    change _+_+_ ≤ _
    change SEAEtaJUnitWork.inverseBits context _ ≤ _ at inverse
    omega
  exact output_bound context field _ _ modulus width

theorem basis_seed_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    SEAEtaNewtonPolynomialInputs.basisBits context ell verification ≤ basisSeed field level verification := by
  have seed := seed_bound context field _ _ modulus (j_seed_bound context field ell level verification modulus positive within)
  have precisionBits := Nat.size_le_size (precision_bound ell level verification positive within)
  have pole := Nat.le_of_lt (pole_bound ell level positive within)
  change SEAEtaJBasisWork.seedBits context _ ≤ _ at seed
  have power : 2*SEAEtaParameters.sourceV ell*
      (SEAEtaJBasisWork.seedBits context (SEAEtaParameterBounds.precision ell verification)+
        (SEAEtaParameterBounds.precision ell verification).size) ≤
      2*level*(seedCap field (jSeed field level verification)+(precisionCap level verification).size) := by gcongr
  unfold SEAEtaNewtonPolynomialInputs.basisBits SEAEtaJBasisWork.commonBits basisSeed
  change (match context.modulus with
    | none => max (SEAEtaJBasisWork.seedBits context (SEAEtaParameterBounds.precision ell verification))
        (2*SEAEtaParameters.sourceV ell*(SEAEtaJBasisWork.seedBits context (SEAEtaParameterBounds.precision ell verification)+
          (SEAEtaParameterBounds.precision ell verification).size))
    | some _ => SEAEtaJBasisWork.seedBits context (SEAEtaParameterBounds.precision ell verification)) ≤ _
  split <;> omega

theorem polynomial_slope_bound (context : Context) (field ell level verification : Nat)
    (modulus : modulusBits context ≤ field) (positive : 0 < ell) (within : ell ≤ level) :
    (SEAEtaNewtonPolynomialInputs.polynomialConfig context ell verification).sourceBits ≤ polynomialSlopeCap field level verification :=
  Nat.add_le_add_right (Nat.add_le_add (source_slope_bound context field ell level verification modulus positive within)
    (basis_seed_bound context field ell level verification modulus positive within)) 1

end Cryptopals.CurveGeneratorSeedBounds
