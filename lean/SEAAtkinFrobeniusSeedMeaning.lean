import SEAAtkinFrobeniusSeedWork
import SEAAtkinMutableCache
import SEAAtkinFiberInput

set_option autoImplicit false
set_option Elab.async false

/-! The fresh actual quotient power is the existing source tower seed.
This derives the prefix invariant from original input rather than asking
the caller to supply a reciprocal or ideal Frobenius cache. -/
namespace Cryptopals.SEAAtkinFrobeniusSeedMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork

theorem product_source (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (SEAQuotientProductWork.step host p initial left right cache).value=SchoofTwoPower.monicArrayProduct p initial left right := by
  let fiber := denote p (initial++[1])
  have data := SEAAtkinFiberInput.appended_unit_fiber p initial
  have actual := SEAQuotientProductWork.value_polynomial host p initial left right cache valid correct
  have reference := SchoofTwoPower.monicArrayProduct_correct p fiber initial left right data.1 data.2.1.symm data.2.2
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  rw [SEAQuotientProductWork.value_normalized,SchoofTwoPower.monicArrayProduct,normalizeFieldArray_idempotent] at arrays
  exact arrays

theorem source_loop (p : Nat) (initial : List Int) (exponent : Nat) (acc base : List Int) :
    SchoofSourceBinaryPower.loop (SchoofTwoPower.monicArrayProduct p initial) exponent acc base=
      SchoofTwoPower.monicArrayPowerLoop p initial exponent acc base := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      rw [SchoofSourceBinaryPower.loop,SchoofTwoPower.monicArrayPowerLoop]
      by_cases zero : exponent=0
      · simp only [zero,↓reduceDIte,↓reduceIte]
      · simp only [zero,↓reduceDIte,↓reduceIte]
        exact ih (exponent/2) (by omega) _ _

theorem power_source (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (exponent : Nat)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (SEAQuotientPowerWork.power host p initial exponent x cache).value=SchoofTwoPower.monicArrayPowerX p initial exponent := by
  have erased := SchoofBinaryPowerWork.erases (SEAQuotientProductWork.step host p initial)
    (SchoofTwoPower.monicArrayProduct p initial) (Reciprocal p initial)
    (SEAQuotientProductWork.reciprocal_preserved host p initial)
    (fun left right state safe => product_source host p initial left right state valid safe)
    exponent [1] x cache correct
  exact erased.trans (source_loop p initial exponent [1] x)

theorem seed_prefix (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    (compute host p input).state.powers=SEAAtkinMutableCache.towerPrefix p input.initial 1 := by
  have correct := (SEAQuotientConstructionWork.cache_from_input host p input.initial.length input.initial (by have := input.large; omega)).2
  have source := power_source host p input.initial p _ input.canonical correct
  change [_]=SEAAtkinMutableCache.towerPrefix p input.initial 1
  rw [source]
  simp [SEAAtkinMutableCache.towerPrefix,SEAAtkinSourceCache.sourceTower]

theorem host_powers_agree (p : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    (compute false p input).state.powers=(compute true p input).state.powers := by
  rw [seed_prefix,seed_prefix]

end Cryptopals.SEAAtkinFrobeniusSeedMeaning
