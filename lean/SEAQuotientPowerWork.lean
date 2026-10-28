import SEAQuotientProductWork
import SchoofCachedPowerWork
import SchoofReferencePowerWork

set_option autoImplicit false

/-! Complete powers in the two generic quotient adapters. Their source
does not reduce the initial base, and the unused final square is retained.
Cache evolution follows the actual multiplication policy in each host. -/
namespace Cryptopals.SEAQuotientPowerWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofModularProductWork

noncomputable def power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    SchoofBinaryPowerWork.Report (List Int) Cache :=
  SchoofBinaryPowerWork.loop (SEAQuotientProductWork.step csharp p initial) exponent [1] value cache

theorem zero_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) (cache : Cache) :
    power csharp p initial 0 value cache=⟨[1],value,cache,0,0,1⟩ :=
  SchoofBinaryPowerWork.zero_exact _ _ _ _

theorem counts_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).rounds=exponent.size ∧
      (power csharp p initial exponent value cache).calls=
        exponent.size+SchoofBinaryPowerWork.ones exponent :=
  ⟨SchoofBinaryPowerWork.rounds_exact _ _ _ _ _,SchoofBinaryPowerWork.calls_exact _ _ _ _ _⟩

theorem reciprocal_preserved (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache)
    (correct : Reciprocal p initial cache) :
    Reciprocal p initial (power csharp p initial exponent value cache).state :=
  SchoofBinaryPowerWork.state_preserved (SEAQuotientProductWork.step csharp p initial) (Reciprocal p initial)
    (SEAQuotientProductWork.reciprocal_preserved csharp p initial) exponent [1] value cache correct

theorem csharp_cache_fixed (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    (power true p initial exponent value cache).state=cache :=
  SchoofBinaryPowerWork.state_preserved (SEAQuotientProductWork.step true p initial) (fun state => state=cache)
    (by intro left right state same; exact same) exponent [1] value cache rfl

theorem product_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) (valid : Canonical p initial)
    (correct : Reciprocal p initial cache) :
    (SEAQuotientProductWork.step csharp p initial left right cache).value=
      SchoofModularProductWork.manual p initial left right := by
  have actual := SEAQuotientProductWork.value_polynomial csharp p initial left right cache valid correct
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial (multiplyIntegerLoops p left right) valid
  have multiplied : denote p (multiplyIntegerLoops p left right)=denote p left*denote p right :=
    multiplyIntegerLoops_correct p left right
  rw [multiplied,Polynomial.modByMonic_eq_mod _ (SchoofCachedPowerWork.modulus_monic p initial)] at reference
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  simpa only [SchoofModularProductWork.manual,SEAQuotientProductWork.value_normalized,
    SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using same

theorem source_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (power csharp p initial exponent value cache).value=
      SchoofSourceBinaryPower.loop (SchoofModularProductWork.manual p initial) exponent [1] value :=
  SchoofBinaryPowerWork.erases (SEAQuotientProductWork.step csharp p initial)
    (SchoofModularProductWork.manual p initial) (Reciprocal p initial)
    (SEAQuotientProductWork.reciprocal_preserved csharp p initial)
    (fun left right state correct => product_erasure csharp p initial left right state valid correct)
    exponent [1] value cache correct

theorem host_values_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (left right : Cache)
    (valid : Canonical p initial) (leftCorrect : Reciprocal p initial left)
    (rightCorrect : Reciprocal p initial right) :
    (power false p initial exponent value left).value=(power true p initial exponent value right).value := by
  rw [source_erasure false p initial exponent value left valid leftCorrect,
    source_erasure true p initial exponent value right valid rightCorrect]

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    normalizeFieldArray p (power csharp p initial exponent value cache).value=
      (power csharp p initial exponent value cache).value :=
  SchoofBinaryPowerWork.accumulator_property (SEAQuotientProductWork.step csharp p initial)
    (fun values => normalizeFieldArray p values=values)
    (fun left right state => SEAQuotientProductWork.value_normalized csharp p initial left right state)
    exponent [1] value cache (SchoofCachedPowerWork.one_normalized p)

theorem value_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (positive : 0 < initial.length) (exponent : Nat)
    (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).value.length ≤ initial.length :=
  SchoofBinaryPowerWork.accumulator_property (SEAQuotientProductWork.step csharp p initial)
    (fun values => values.length ≤ initial.length)
    (fun left right state => SEAQuotientProductWork.value_length csharp p initial left right state)
    exponent [1] value cache (by simp only [List.length_singleton]; omega)

theorem residue_power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    SchoofCachedPowerWork.residue p initial (power csharp p initial exponent value cache).value=
      (SchoofCachedPowerWork.residue p initial value)^exponent := by
  rw [source_erasure csharp p initial exponent value cache valid correct,
    SchoofSourceBinaryPower.loop_meaning (SchoofModularProductWork.manual p initial)
      (SchoofCachedPowerWork.residue p initial) (fun left right => SchoofCachedPowerWork.manual_residue p initial left right valid)]
  have one : SchoofCachedPowerWork.residue p initial [1]=1 := by
    unfold SchoofCachedPowerWork.residue denote
    simp only [castCoefficients,Int.cast_one,fromCoefficients_cons,fromCoefficients_empty,
      mul_zero,add_zero]
    exact map_one (AdjoinRoot.mk _)
  rw [one,_root_.one_mul]

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (positive : 0 < initial.length) (exponent : Nat)
    (value : List Int) (cache : Cache) (valid : Canonical p initial)
    (correct : Reciprocal p initial cache) :
    denote p (power csharp p initial exponent value cache).value=
      (denote p value)^exponent % denote p (initial++[1]) := by
  have equation := residue_power csharp p initial exponent value cache valid correct
  unfold SchoofCachedPowerWork.residue at equation
  rw [← map_pow] at equation
  have congruent := Polynomial.mod_eq_of_dvd_sub (AdjoinRoot.mk_eq_mk.mp equation)
  rw [SchoofReferencePowerWork.small_fixed p initial _ 1 (by simp)
    (value_length csharp p initial positive exponent value cache)] at congruent
  exact congruent

theorem loop_closed (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial)
    (degree : initial.length ≤ width) (positive : 0 < width) (exponent : Nat)
    (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (cache : Cache)
    (bounded : Bounded height width value) (cacheValid : StateBound p width cache) :
    let result := power csharp p initial exponent value cache
    Bounded height width result.value ∧ Bounded height width result.base ∧
      StateBound p width result.state ∧
      result.cost ≤ exponent.size*(2*SEAQuotientProductWork.budget csharp height initial.length width+
        SchoofBinaryPowerWork.bitBudget exponentBits)+1 :=
  SchoofBinaryPowerWork.bounded_cost (SEAQuotientProductWork.step csharp p initial)
    (Bounded height width) (StateBound p width) (SEAQuotientProductWork.budget csharp height initial.length width)
    exponentBits (SEAQuotientProductWork.step_closed csharp p height width within initial valid degree positive)
    exponent exponentBound [1] value cache
    (SchoofCachedPowerWork.seed_bounded p height width (Fact.out : Nat.Prime p).one_lt within positive) bounded cacheValid

noncomputable def cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) : Nat :=
  (power csharp p initial exponent value cache).cost+SchoofSchoolbookWork.charge exponent 0+2

def budget (csharp : Bool) (height degree width exponentBits : Nat) : Nat :=
  exponentBits*(2*SEAQuotientProductWork.budget csharp height degree width+
    SchoofBinaryPowerWork.bitBudget exponentBits)+(exponentBits+1)^2+3

theorem complete_cost (csharp : Bool) (p height width exponentBits : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial)
    (degree : initial.length ≤ width) (positive : 0 < width) (exponent : Nat)
    (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (cache : Cache)
    (bounded : Bounded height width value) (cacheValid : StateBound p width cache) :
    cost csharp p initial exponent value cache ≤ budget csharp height initial.length width exponentBits := by
  have loop := (loop_closed csharp p height width exponentBits within initial valid degree positive
    exponent exponentBound value cache bounded cacheValid).2.2.2
  have scale := Nat.mul_le_mul_right (2*SEAQuotientProductWork.budget csharp height initial.length width+
    SchoofBinaryPowerWork.bitBudget exponentBits) exponentBound
  have guard := SchoofSubtractionRowWork.charge_of_sizes exponent 0 exponentBits 0 exponentBound (by decide)
  simp only [Nat.add_zero] at guard
  unfold cost budget
  omega

end Cryptopals.SEAQuotientPowerWork
