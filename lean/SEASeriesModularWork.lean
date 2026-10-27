import SEASeriesModularDivision

set_option autoImplicit false

/-! Complete modular denominator arithmetic, including the unreduced
C# Euclidean entry, Python's initial/final reductions, the nonunit guard,
the actual signed product and every final normalization temporary. -/
namespace Cryptopals.SEASeriesModularWork

open EuclidCoefficientInvariant EuclidInverseTrace SEASeriesEuclidStart
open SEASeriesModularDivision SchoofCrtStepWork

def entryCost (csharp : Bool) (divisor modulus : Nat) : Nat :=
  if csharp then EuclidInverseWork.cost (rawInitial divisor modulus)+4 else
    charge divisor modulus+EuclidInverseWork.cost (initial divisor modulus)+charge modulus 1+6

def entryBudget (divisorBits modulusBits : Nat) : Nat :=
  rawBudget divisorBits modulusBits+2*(2*(divisorBits+modulusBits+2)+1)^2+20

theorem entry_cost (csharp : Bool) (divisor modulus divisorBits modulusBits : Nat)
    (positive : 0 < modulus) (hd : divisor.size ≤ divisorBits) (hm : modulus.size ≤ modulusBits) :
    entryCost csharp divisor modulus ≤ entryBudget divisorBits modulusBits := by
  have raw := raw_complete_cost divisor modulus divisorBits modulusBits positive hd hm
  have reduced := EuclidInverseWork.initial_cost divisor modulus modulusBits positive (Nat.size_le.mp hm)
  have lower : EuclidInverseWork.budget modulusBits ≤ rawBudget divisorBits modulusBits := by
    unfold rawBudget; omega
  have first := charge_bound divisor modulus (divisorBits+modulusBits+2)
    (by simpa only [Int.natAbs_natCast] using (show divisor.size ≤ divisorBits+modulusBits+2 by omega))
    (by simpa only [Int.natAbs_natCast] using (show modulus.size ≤ divisorBits+modulusBits+2 by omega))
  have second := charge_bound modulus 1 (divisorBits+modulusBits+2)
    (by simpa only [Int.natAbs_natCast] using (show modulus.size ≤ divisorBits+modulusBits+2 by omega)) (by simp)
  unfold entryCost entryBudget
  split <;> omega

def cost (context : SEASeriesReductionWork.Context) (value : Int) (divisor modulus : Nat) : Nat :=
  let state := final context.csharp divisor modulus
  let factor := coefficient context.csharp divisor modulus
  entryCost context.csharp divisor modulus+charge state.oldR 1+4+
    if state.oldR=1 then
      (if context.csharp then 0 else SEASeriesReductionWork.cost context state.oldS)+
      charge value factor+SEASeriesReductionWork.cost context (value*factor)+7
    else 0

def budget (context : SEASeriesReductionWork.Context) (inputBits divisorBits modulus : Nat) : Nat :=
  entryBudget divisorBits modulus.size+(2*(modulus.size+1)+1)^2+4+
    SEASeriesReductionWork.budget context modulus.size+(2*(inputBits+modulus.size)+1)^2+
    SEASeriesReductionWork.budget context (inputBits+modulus.size)+7

theorem product_bits (csharp : Bool) (value : Int) (divisor modulus inputBits : Nat)
    (positive : 0 < modulus) (bounded : value.natAbs.size ≤ inputBits) :
    (value*coefficient csharp divisor modulus).natAbs.size ≤ inputBits+modulus.size :=
  signed_product_bits value _ inputBits modulus.size bounded (coefficient_bits csharp divisor modulus positive)

theorem complete_cost (context : SEASeriesReductionWork.Context) (value : Int)
    (divisor modulus inputBits divisorBits : Nat) (modular : context.modulus=some modulus)
    (bounded : value.natAbs.size ≤ inputBits) (hd : divisor.size ≤ divisorBits) :
    cost context value divisor modulus ≤ budget context inputBits divisorBits modulus := by
  have positive : 0 < modulus := by have := context.valid modulus modular; omega
  have entry := entry_cost context.csharp divisor modulus divisorBits modulus.size positive hd (le_refl _)
  have remainderBound := final_remainder_bound context.csharp divisor modulus positive
  have oldBits := final_coefficient_bits context.csharp divisor modulus positive
  have factorBits := coefficient_bits context.csharp divisor modulus positive
  have guard := charge_bound (final context.csharp divisor modulus).oldR 1 (modulus.size+1)
    (by simpa only [Int.natAbs_natCast] using
      ((Nat.size_le_size remainderBound).trans (show modulus.size ≤ modulus.size+1 by omega))) (by simp)
  have normalized := SEASeriesReductionWork.complete_cost context (final context.csharp divisor modulus).oldS modulus.size oldBits
  have coefficientCost : (if context.csharp then 0 else
      SEASeriesReductionWork.cost context (final context.csharp divisor modulus).oldS) ≤
      SEASeriesReductionWork.budget context modulus.size := by split <;> omega
  have multiplied := charge_bound value (coefficient context.csharp divisor modulus) (inputBits+modulus.size)
    (by omega) (by omega)
  have productBound := product_bits context.csharp value divisor modulus inputBits positive bounded
  have last := SEASeriesReductionWork.complete_cost context
    (value*coefficient context.csharp divisor modulus) (inputBits+modulus.size) productBound
  simp only [cost,budget]
  split <;> omega

theorem rejected_cost (context : SEASeriesReductionWork.Context) (value : Int) (divisor modulus : Nat)
    (nonunit : (final context.csharp divisor modulus).oldR ≠ 1) :
    cost context value divisor modulus =
      entryCost context.csharp divisor modulus+charge (final context.csharp divisor modulus).oldR 1+4 := by
  simp only [cost,nonunit,ite_false,Nat.add_zero]

theorem budget_mono (context : SEASeriesReductionWork.Context) (inputBits divisorBits larger modulus : Nat)
    (within : divisorBits ≤ larger) :
    budget context inputBits divisorBits modulus ≤ budget context inputBits larger modulus := by
  have first := Nat.pow_le_pow_left (show 2*(divisorBits+modulus.size+2)+1 ≤ 2*(larger+modulus.size+2)+1 by omega) 2
  have second := Nat.pow_le_pow_left (show 2*(divisorBits+modulus.size)+1 ≤ 2*(larger+modulus.size)+1 by omega) 2
  have raw : rawBudget divisorBits modulus.size ≤ rawBudget larger modulus.size := by
    unfold rawBudget EuclidInverseWork.roundBudget
    omega
  unfold budget entryBudget
  omega

end Cryptopals.SEASeriesModularWork
