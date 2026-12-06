import ConcreteRSA61BsgsBudget
import DuplicateRSA61FactorTables
import RSA61PowerBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Fixed factor-table guard profile. Each host checks every listed factor
with trial division and deterministic seven-base Miller--Rabin because all
factors are below 2^64. Python does this for both `solve` calls; C# adds
one more full pair in its top-level regression guard. This specified bit
price charges the complete potential loops, including early exits. -/
namespace Cryptopals.ConcreteRSA61PrimeGuardWork

open Cryptopals.ConcreteRSA61BsgsBudget
open Cryptopals.EuclideanWorkBound
open Cryptopals.RSA61PowerBitWork
open Cryptopals.RSA61ModMultiplyBitWork

def allFactors : List Nat := factorsP ++ factorsQ

def trialChecks : Nat :=
  (allFactors.map fun factor => factor.sqrt - 1).sum

def millerRounds : Nat :=
  (allFactors.map fun factor => if factor ≤ 37 then 0 else 7).sum

theorem source_factor_tables :
    factorsP = DuplicateRSA61FactorTables.pFactors ∧
    factorsQ = DuplicateRSA61FactorTables.qFactors := by
  decide

theorem all_factors_prime :
    ∀ factor ∈ allFactors, factor.Prime := by
  intro factor member
  rw [allFactors, List.mem_append] at member
  obtain ⟨left, right⟩ := source_factor_tables
  rcases member with inP | inQ
  · rw [left] at inP
    exact DuplicateRSA61FactorTables.p_factor_table_primes factor inP
  · rw [right] at inQ
    exact DuplicateRSA61FactorTables.q_factor_table_primes factor inQ

theorem exact_guard_counts :
    allFactors.length = 19 ∧ trialChecks = 4013 ∧
    millerRounds = 119 ∧
    ∀ factor ∈ allFactors, factor < 2 ^ 18 := by
  decide +kernel

theorem power18_price (base exponent modulus : Nat)
    (positive : 0 < modulus) (baseBound : base < 2 ^ 256)
    (exponentBound : exponent < 2 ^ 18)
    (modulusBound : modulus < 2 ^ 18) :
    (bitCountedPower base exponent modulus).2 ≤ 18100000 := by
  have wideModulus : modulus < 2 ^ 128 :=
    modulusBound.trans (by norm_num)
  have cost := bit_counted_cost_le_rounds base exponent modulus
    positive baseBound wideModulus
  have rounds : GroupEntry.rounds exponent ≤ 18 := by
    by_cases zero : exponent = 0
    · subst exponent
      simp [GroupEntry.rounds]
    · rw [GroupEntry.positive_rounds exponent (Nat.pos_of_ne_zero zero)]
      have log := (Nat.log2_lt zero).mpr exponentBound
      omega
  omega

theorem trial_division_price (value divisor : Nat)
    (valueBound : value < 2 ^ 18)
    (divisorBound : divisor < 2 ^ 9) :
    divisionCharge value divisor ≤ 784 := by
  have valueSize : value.size ≤ 18 := Nat.size_le.mpr valueBound
  have divisorSize : divisor.size ≤ 9 := Nat.size_le.mpr divisorBound
  unfold divisionCharge
  nlinarith

def onePairGuardCost : Nat :=
  trialChecks * 784 +
  allFactors.length * 12 * 625 +
  millerRounds * (18100000 + 18 * 279554 + 18 * 128) +
  allFactors.length * (18 * 100 + 2304)

theorem one_pair_guard_cost_le : onePairGuardCost ≤ 3000000000 := by
  have counts := exact_guard_counts
  dsimp only [onePairGuardCost]
  omega

theorem python_guard_cost_le :
    2 * onePairGuardCost ≤ 6000000000 := by
  have one := one_pair_guard_cost_le
  omega

theorem csharp_guard_cost_le :
    3 * onePairGuardCost + 1000000 ≤ 9001000000 := by
  have one := one_pair_guard_cost_le
  nlinarith

end Cryptopals.ConcreteRSA61PrimeGuardWork
