import SchoofModularProductWork
import Mathlib.RingTheory.AdjoinRoot

set_option autoImplicit false

/-! Complete native polynomial powers with real reciprocal-cache state.
Signed bases need no initial normalization. A quotient-ring theorem covers
all monic degrees; exact canonical remainders require positive degree,
because exponent zero literally returns [1]. -/
namespace Cryptopals.SchoofCachedPowerWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofSchoolbookWork

def allowed (exponent : Int) : Bool := decide (0 ≤ exponent)

theorem allowed_iff (exponent : Int) : allowed exponent=true ↔ 0 ≤ exponent := by
  simp only [allowed,decide_eq_true_eq]

theorem negative_rejected (exponent : Int) : allowed exponent=false ↔ exponent < 0 := by
  simp only [allowed,decide_eq_false_iff_not]
  omega

def power (csharp : Bool) (p : Nat) (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    SchoofBinaryPowerWork.Report (List Int) Cache :=
  SchoofBinaryPowerWork.loop (step csharp p initial) exponent [1] value cache

theorem zero_exact (csharp : Bool) (p : Nat) (initial value : List Int) (cache : Cache) :
    power csharp p initial 0 value cache=⟨[1],value,cache,0,0,1⟩ :=
  SchoofBinaryPowerWork.zero_exact _ _ _ _

theorem rounds_exact (csharp : Bool) (p : Nat) (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).rounds=exponent.size :=
  SchoofBinaryPowerWork.rounds_exact _ _ _ _ _

theorem calls_exact (csharp : Bool) (p : Nat) (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).calls=exponent.size+SchoofBinaryPowerWork.ones exponent :=
  SchoofBinaryPowerWork.calls_exact _ _ _ _ _

theorem state_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (exponent : Nat) (value : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (power csharp p initial exponent value cache).state :=
  SchoofBinaryPowerWork.state_preserved (step csharp p initial) (Reciprocal p initial)
    (SchoofModularProductWork.state_reciprocal csharp p initial) exponent [1] value cache correct

theorem erases (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) (exponent : Nat) (value : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    (power csharp p initial exponent value cache).value=
      SchoofSourceBinaryPower.loop (manual p initial) exponent [1] value :=
  SchoofBinaryPowerWork.erases (step csharp p initial) (manual p initial) (Reciprocal p initial)
    (SchoofModularProductWork.state_reciprocal csharp p initial)
    (fun left right state => value_eq_manual csharp p initial left right state valid)
    exponent [1] value cache correct

noncomputable def residue (p : Nat) [Fact (Nat.Prime p)] (initial values : List Int) :
    AdjoinRoot (denote p (initial++[1])) :=
  AdjoinRoot.mk _ (denote p values)

theorem manual_residue (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int) (valid : Canonical p initial) :
    residue p initial (manual p initial left right)=residue p initial left*residue p initial right := by
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial (multiplyIntegerLoops p left right) valid
  have multiplied : denote p (multiplyIntegerLoops p left right)=denote p left*denote p right :=
    multiplyIntegerLoops_correct p left right
  rw [multiplied] at reference
  unfold residue
  rw [← map_mul]
  change AdjoinRoot.mk _ (denote p (manual p initial left right))=_
  rw [show denote p (manual p initial left right)=(denote p left*denote p right)%ₘdenote p (initial++[1]) from reference]
  exact AdjoinRoot.mk_eq_mk.mpr (dvd_modByMonic_sub _ _)

theorem residue_power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) (exponent : Nat) (value : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    residue p initial (power csharp p initial exponent value cache).value=(residue p initial value)^exponent := by
  rw [erases csharp p initial valid exponent value cache correct,
    SchoofSourceBinaryPower.loop_meaning (manual p initial) (residue p initial) (fun left right => manual_residue p initial left right valid)]
  have one : residue p initial [1]=1 := by
    unfold residue denote
    simp only [castCoefficients,Int.cast_one,fromCoefficients_cons,fromCoefficients_empty,
      mul_zero,add_zero,map_one]
  rw [one,_root_.one_mul]

theorem modulus_monic (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) : (denote p (initial++[1])).Monic := by
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.monic

theorem polynomial_mod_power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) (exponent : Nat) (value : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    denote p (power csharp p initial exponent value cache).value %ₘ denote p (initial++[1])=
      (denote p value)^exponent %ₘ denote p (initial++[1]) := by
  have equation := residue_power csharp p initial valid exponent value cache correct
  unfold residue at equation
  rw [← map_pow] at equation
  have reduced := congrArg (AdjoinRoot.modByMonicHom (modulus_monic p initial)) equation
  simpa only [AdjoinRoot.modByMonicHom_mk] using reduced

theorem one_normalized (p : Nat) [Fact (Nat.Prime p)] : normalizeFieldArray p [1]=[1] :=
  (normalizeFieldArray_eq_one_iff_polynomial_one p [1]).mpr (by
    simp only [castCoefficients,Int.cast_one,fromCoefficients_cons,fromCoefficients_empty,mul_zero,add_zero,map_one])

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (exponent : Nat) (value : List Int) (cache : Cache) :
    normalizeFieldArray p (power csharp p initial exponent value cache).value=(power csharp p initial exponent value cache).value :=
  SchoofBinaryPowerWork.accumulator_property (step csharp p initial)
    (fun values => normalizeFieldArray p values=values)
    (fun left right state => value_canonical csharp p (Fact.out : Nat.Prime p).pos initial left right state)
    exponent [1] value cache (one_normalized p)

theorem value_length (csharp : Bool) (p : Nat) (initial : List Int) (positiveDegree : 0 < initial.length)
    (exponent : Nat) (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).value.length ≤ initial.length :=
  SchoofBinaryPowerWork.accumulator_property (step csharp p initial)
    (fun values => values.length ≤ initial.length)
    (fun left right state => SchoofModularProductWork.value_length csharp p initial left right state)
    exponent [1] value cache (by simp only [List.length_singleton]; omega)

theorem small_fixed (p : Nat) [Fact (Nat.Prime p)] (initial values : List Int) (length : values.length ≤ initial.length) :
    denote p values %ₘ denote p (initial++[1])=denote p values := by
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have degree : (denote p (initial++[1])).natDegree=initial.length := by
    simpa only [denote,normalized_polynomial_is_scaled,Int.cast_one,map_one,_root_.mul_one] using certified.natDegree_eq
  have actual := SchoofFastReduction.remainder_of_high_cells (denote p (initial++[1])) (denote p values) 0
    (modulus_monic p initial) (by
      intro index high
      simp only [mul_zero,sub_zero]
      exact fromCoefficients_coeff_outside _ index (by rw [castCoefficients_length]; rw [degree] at high; omega))
  simpa only [mul_zero,sub_zero] using actual.symm

theorem canonical_remainder (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) (positiveDegree : 0 < initial.length) (exponent : Nat) (value : List Int)
    (cache : Cache) (correct : Reciprocal p initial cache) :
    denote p (power csharp p initial exponent value cache).value=
      (denote p value)^exponent %ₘ denote p (initial++[1]) := by
  have actual := polynomial_mod_power csharp p initial valid exponent value cache correct
  rw [small_fixed p initial _ (value_length csharp p initial positiveDegree exponent value cache)] at actual
  exact actual

theorem seed_bounded (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height) (widthPositive : 0 < width) :
    Bounded height width [1] := by
  apply canonical_bounded p height width within
  · intro value member
    have same : value=1 := List.mem_singleton.mp member
    subst value
    exact ⟨by decide,by exact_mod_cast oneLt⟩
  · simp only [List.length_singleton]
    omega

theorem bounded_cost (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial : List Int) (valid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (valueBound : Bounded height width value)
    (cache : Cache) (cacheBound : StateBound p width cache) :
    let final := power csharp p initial exponent value cache
    Bounded height width final.value ∧ Bounded height width final.base ∧ StateBound p width final.state ∧
      final.cost ≤ exponent.size*(2*SchoofModularProductWork.budget height initial.length width+SchoofBinaryPowerWork.bitBudget exponentBits)+1 :=
  SchoofBinaryPowerWork.bounded_cost (step csharp p initial) (Bounded height width) (StateBound p width)
    (SchoofModularProductWork.budget height initial.length width) exponentBits
    (step_closed csharp p height width oneLt within initial valid degreeBound widthPositive)
    exponent exponentBound [1] value cache (seed_bounded p height width oneLt within widthPositive) valueBound cacheBound

def cost (csharp : Bool) (p : Nat) (initial : List Int) (exponent : Nat) (value : List Int) (cache : Cache) : Nat :=
  (power csharp p initial exponent value cache).cost+charge exponent 0+2

def budget (height degree width exponentBits : Nat) : Nat :=
  exponentBits*(2*SchoofModularProductWork.budget height degree width+SchoofBinaryPowerWork.bitBudget exponentBits)+
    (exponentBits+1)^2+3

theorem cost_bound (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial : List Int) (valid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits) (value : List Int) (valueBound : Bounded height width value)
    (cache : Cache) (cacheBound : StateBound p width cache) :
    cost csharp p initial exponent value cache ≤ budget height initial.length width exponentBits := by
  have loopWork := (bounded_cost csharp p height width exponentBits oneLt within initial valid degreeBound widthPositive
    exponent exponentBound value valueBound cache cacheBound).2.2.2
  have scaled := Nat.mul_le_mul_right
    (2*SchoofModularProductWork.budget height initial.length width+SchoofBinaryPowerWork.bitBudget exponentBits) exponentBound
  have argument := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 0 exponentBits 0 exponentBound (by decide)
  simp only [Nat.add_zero] at argument
  unfold cost budget
  omega

def fresh : Cache := ⟨[1],by decide⟩

theorem fresh_reciprocal (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) : Reciprocal p initial fresh := by
  exact SchoofNewtonCacheLifecycle.reset_reciprocal p initial

theorem fresh_bounded (p width : Nat) (oneLt : 1 < p) (widthPositive : 0 < width) : StateBound p width fresh := by
  constructor
  · intro value member
    have same : value=1 := List.mem_singleton.mp member
    subst value
    exact ⟨by decide,by exact_mod_cast oneLt⟩
  · change ([1] : List Int).length ≤ 2*width
    simp only [List.length_singleton]
    omega


theorem value_length_positive (csharp : Bool) (p : Nat) (initial : List Int) (exponent : Nat)
    (positive : 0 < exponent) (value : List Int) (cache : Cache) :
    (power csharp p initial exponent value cache).value.length ≤ initial.length :=
  SchoofBinaryPowerWork.positive_result_property (step csharp p initial)
    (fun values => values.length ≤ initial.length)
    (fun left right state => SchoofModularProductWork.value_length csharp p initial left right state)
    exponent positive [1] value cache

theorem positive_canonical_remainder (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) (exponent : Nat) (positive : 0 < exponent) (value : List Int)
    (cache : Cache) (correct : Reciprocal p initial cache) :
    denote p (power csharp p initial exponent value cache).value=
      (denote p value)^exponent %ₘ denote p (initial++[1]) := by
  have actual := polynomial_mod_power csharp p initial valid exponent value cache correct
  rw [small_fixed p initial _ (value_length_positive csharp p initial exponent positive value cache)] at actual
  exact actual

end Cryptopals.SchoofCachedPowerWork
