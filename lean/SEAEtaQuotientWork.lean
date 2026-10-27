import SEAEtaQuotientBounds

set_option autoImplicit false

/-! Complete source-ordered quotient/unit/reciprocal arithmetic, including
both accepted guards, host-specific substitution and the copied prefix. -/
namespace Cryptopals.SEAEtaQuotientWork

open SEASeriesReductionWork SEAEtaQuotientBounds

def substitutionWork (context : Context) (ell precision : Nat) : Nat :=
  if context.csharp then SEAEtaSubstituteWork.csharpWork (eta ell precision) ell (ell*precision)
  else SEAEtaSubstituteWork.pythonWork (eta ell precision) ell (ell*precision)

structure Report where
  unit : List Int
  reciprocal : List Int
  work : Nat

def compute (context : Context) (ell s precision : Nat) : Report :=
  let etaReport := SEAEtaEulerWork.compute (ell*precision)
  let firstInverse := SEASeriesInverseWork.compute context (substituted ell precision) (ell*precision)
  let quotientReport := quotient context ell precision
  let powerReport := SEAEtaQuotientBounds.unit context ell s precision
  let secondInverse := SEASeriesInverseWork.compute context (retained context ell s precision) precision
  ⟨powerReport.values,SEAEtaQuotientBounds.reciprocal context ell s precision,
    etaReport.work+substitutionWork context ell precision+firstInverse.work+quotientReport.work+
      powerReport.work+precision+11+secondInverse.work⟩

def budget (context : Context) (ell s precision : Nat) : Nat :=
  SEAEtaEulerWork.budget (ell*precision)+SEAEtaSubstituteWork.budget ell (ell*precision) 1+
    SEASeriesInverseWork.budget context 1 (ell*precision)+
    SEASeriesMultiplyWork.budget context 1 (inverseBits context ell precision) (ell*precision)+
    SEASeriesPowerWork.entryBudget context (ell*precision) (2*s) (quotientBits context ell precision)+
    precision+11+SEASeriesInverseWork.budget context (unitBits context ell s precision) precision

theorem substitution_cost (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    substitutionWork context ell precision≤SEAEtaSubstituteWork.budget ell (ell*precision) 1 := by
  unfold substitutionWork
  split
  · exact SEAEtaSubstituteWork.csharp_complete_cost _ _ _ 1 (Nat.mul_pos he hp) he (eta_bounds ell precision)
  · exact SEAEtaSubstituteWork.python_complete_cost _ _ _ 1 he (eta_bounds ell precision)

theorem complete_cost (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (compute context ell s precision).work≤budget context ell s precision := by
  have seed := SEAEtaEulerWork.complete_cost (ell*precision) (Nat.mul_pos he hp)
  have sub := substitution_cost context ell precision he hp
  have first := SEASeriesInverseWork.complete_cost context (substituted ell precision) (ell*precision) 1
    (Nat.mul_pos he hp) (substituted_bounds ell precision)
  have product := SEASeriesMultiplyWork.complete_cost context (eta ell precision) (inverse context ell precision)
    1 (inverseBits context ell precision) (ell*precision) (eta_bounds ell precision) (inverse_bounds context ell precision he hp)
  have powered := SEASeriesPowerWork.complete_cost context (quotient context ell precision).values (ell*precision) (2*s)
    (quotientBits context ell precision) (quotient_bounds context ell precision he hp)
  have second := SEASeriesInverseWork.complete_cost context (retained context ell s precision) precision
    (unitBits context ell s precision) hp (retained_bounds context ell s precision he hp)
  dsimp only [compute,budget,quotient,SEAEtaQuotientBounds.unit] at *
  omega

theorem unit_values (context : Context) (ell s precision : Nat) :
    (compute context ell s precision).unit=(SEAEtaQuotientBounds.unit context ell s precision).values := rfl

theorem reciprocal_values (context : Context) (ell s precision : Nat) :
    (compute context ell s precision).reciprocal=SEAEtaQuotientBounds.reciprocal context ell s precision := rfl

theorem unit_bounds (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (compute context ell s precision).unit (unitBits context ell s precision) :=
  SEAEtaQuotientBounds.unit_bounds context ell s precision he hp

theorem reciprocal_bounds (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (compute context ell s precision).reciprocal (reciprocalBits context ell s precision) :=
  SEAEtaQuotientBounds.reciprocal_bounds context ell s precision he hp

theorem unit_length (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (compute context ell s precision).unit.length=ell*precision := SEAEtaQuotientBounds.unit_length context ell s precision he hp

theorem reciprocal_length (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (compute context ell s precision).reciprocal.length=precision := SEAEtaQuotientBounds.reciprocal_length context ell s precision he hp

theorem unit_one (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (compute context ell s precision).unit.getD 0 0=1 := SEAEtaQuotientBounds.unit_one context ell s precision he hp

theorem reciprocal_one (context : Context) (ell s precision : Nat) :
    (compute context ell s precision).reciprocal.getD 0 0=1 := SEAEtaQuotientBounds.reciprocal_one context ell s precision

end Cryptopals.SEAEtaQuotientWork
