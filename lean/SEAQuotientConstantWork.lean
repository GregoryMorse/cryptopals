import SEAQuotientReductionWork
import SchoofReferencePowerWork

set_option autoImplicit false

/-! Constant embedding in a positive-degree quotient. Signed, unreduced
coefficients use their original height; reducing a constant is not free
in either native adapter, even when its residue is zero. -/
namespace Cryptopals.SEAQuotientConstantWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofModularProductWork

noncomputable def step (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let reduced := SEAQuotientReductionWork.execute csharp p initial [value] cache
  ⟨reduced.value,reduced.state,reduced.cost+1⟩

def budget (csharp : Bool) (height inputHeight degree width : Nat) : Nat :=
  SEAQuotientReductionWork.budget csharp height inputHeight 1 degree (2*width)+1

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) :
    normalizeFieldArray p (step csharp p initial value cache).value=
      (step csharp p initial value cache).value :=
  SEAQuotientReductionWork.value_normalized csharp p initial [value] cache

theorem value_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) (positive : 0 < initial.length)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (step csharp p initial value cache).value=normalizeFieldArray p [value] := by
  have actual := SEAQuotientReductionWork.value_polynomial csharp p initial [value] cache valid correct
  rw [SchoofReferencePowerWork.small_fixed p initial [value] 1 (by simp) (by simp; omega)] at actual
  have normalized := normalizeFieldArray_polynomial p [value]
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans normalized.symm)
  change normalizeFieldArray p (step csharp p initial value cache).value=
    normalizeFieldArray p (normalizeFieldArray p [value]) at same
  simpa only [value_normalized,normalizeFieldArray_idempotent] using same

theorem value_constant (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) (positive : 0 < initial.length)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (step csharp p initial value cache).value=C (value : ZMod p) := by
  rw [value_exact csharp p initial value cache positive valid correct]
  change fromCoefficients (castCoefficients p (normalizeFieldArray p [value]))=C (value : ZMod p)
  rw [normalizeFieldArray_polynomial]
  simp only [castCoefficients,fromCoefficients_cons,fromCoefficients_empty,mul_zero,add_zero]

theorem value_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (value : Int) (cache : Cache)
    (degree : initial.length ≤ width) :
    Bounded height width (step csharp p initial value cache).value :=
  SEAQuotientReductionWork.value_bounded csharp p height width within initial [value] cache degree

theorem cache_bounded (csharp : Bool) (p width : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) (positive : 0 < width)
    (valid : StateBound p width cache) :
    StateBound p width (step csharp p initial value cache).state :=
  SEAQuotientReductionWork.cache_bounded csharp p (2*width) initial [value] cache valid.1
    (by simp only [List.length_singleton]; omega) valid.2

theorem reciprocal_preserved (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step csharp p initial value cache).state :=
  SEAQuotientReductionWork.reciprocal_preserved csharp p initial [value] cache correct

theorem host_values_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (value : Int) (left right : Cache) (positive : 0 < initial.length)
    (valid : Canonical p initial) (leftCorrect : Reciprocal p initial left)
    (rightCorrect : Reciprocal p initial right) :
    (step false p initial value left).value=(step true p initial value right).value := by
  rw [value_exact false p initial value left positive valid leftCorrect,
    value_exact true p initial value right positive valid rightCorrect]

theorem complete_cost (csharp : Bool) (p height inputHeight width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (value : Int) (cache : Cache)
    (valid : Canonical p initial) (degree : initial.length ≤ width) (positive : 0 < width)
    (bounded : value.natAbs.size ≤ inputHeight) (cacheValid : StateBound p width cache) :
    (step csharp p initial value cache).cost ≤ budget csharp height inputHeight initial.length width := by
  have reduction := SEAQuotientReductionWork.complete_cost csharp p height inputHeight (2*width)
    within initial [value] cache valid cacheValid.1 (by omega)
    (by simp only [List.length_singleton]; omega) cacheValid.2
    (by intro next member; simpa only [List.mem_singleton.mp member] using bounded)
  exact Nat.add_le_add_right reduction 1

end Cryptopals.SEAQuotientConstantWork
