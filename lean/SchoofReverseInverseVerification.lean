import SchoofFastReducerWork

set_option autoImplicit false

/-! The literal positive-width C# reciprocal verifier. A correct cache
implies every check, including exact returned and retained lengths;
the complete verification product and scan are charged. -/
namespace Cryptopals.SchoofReverseInverseVerification

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofNewtonStepWork SchoofPolynomialArithmeticWork
open SchoofSchoolbookWork SchoofFastReducerWork

def constant (index : Nat) : Int := if index=0 then 1 else 0

def verify (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) : Bool :=
  if target=0 then false else
    let grown := SchoofNewtonCacheExecution.grow true p a target cache positive
    let inverse := grown.cache.take target
    let multiplied := product true p a inverse
    decide (inverse.length=target) && decide (grown.cache.length=max cache.length target) &&
      (List.range target).all (fun index => decide ((cell multiplied index)%(p:Int)=constant index))

theorem zero_rejected (p : Nat) (a cache : List Int) (positive : 0<cache.length) :
    verify p a 0 cache positive=false := by simp only [verify,↓reduceIte]

theorem constant_canonical (p : Nat) (oneLt : 1<p) (index : Nat) : Cell p (constant index) := by
  unfold constant
  split <;> constructor <;> omega

theorem product_canonical (p : Nat) (positive : 0<p) (left right : List Int) :
    Canonical p (product true p left right) := normalized_canonical p positive _

theorem reciprocal_cells (p : Nat) [Fact (Nat.Prime p)] (a inverse : List Int) (target : Nat)
    (correct : (X : Polynomial (ZMod p))^target ∣ 1-denote p a*denote p inverse) :
    ∀ index<target, (cell (product true p a inverse) index)%(p:Int)=constant index := by
  intro index smaller
  have equation := (X_pow_dvd_iff.mp correct) index smaller
  rw [Polynomial.coeff_sub,← product_denotation true p a inverse,coefficient_cell] at equation
  have equality : ((cell (product true p a inverse) index : Int) : ZMod p)=(constant index : Int) := by
    simpa only [constant,Polynomial.coeff_one,Int.cast_ite,Int.cast_one,Int.cast_zero] using (sub_eq_zero.mp equation).symm
  have congruence := (ZMod.intCast_eq_intCast_iff' (cell (product true p a inverse) index) (constant index) p).mp equality
  rw [cell_reduced p (constant index) (constant_canonical p (Fact.out : Nat.Prime p).one_lt index)] at congruence
  exact congruence

theorem accepts (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (target : Nat) (targetPositive : 0<target)
    (cache : List Int) (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p a*denote p cache) :
    verify p a target cache positive=true := by
  have length := SchoofNewtonCacheExecution.returned_length true p a target cache positive
  have retained := SchoofNewtonCacheExecution.length_exact true p a target cache positive
  have certificate := SchoofNewtonCacheExecution.returned_reciprocal true p a target cache positive correct
  have all := reciprocal_cells p a (SchoofNewtonCacheExecution.returned true p a target cache positive) target certificate
  unfold verify
  rw [ite_eq_right (by omega)]
  dsimp only
  simp only [Bool.and_eq_true,decide_eq_true_eq]
  refine ⟨⟨length,retained⟩,?_⟩
  apply List.all_eq_true.mpr
  intro index member
  exact decide_eq_true (all index (List.mem_range.mp member))

def checkCost (p : Nat) (multiplied : List Int) (index : Nat) : Nat :=
  charge (cell multiplied index) p+charge ((cell multiplied index)%(p:Int)) (constant index)+6

def checkBudget (bits : Nat) : Nat := (2*bits+1)^2+(bits+2)^2+6

theorem check_cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits)
    (multiplied : List Int) (valid : Canonical p multiplied) (index : Nat) :
    checkCost p multiplied index ≤ checkBudget bits := by
  have size := SchoofFastCellWork.canonical_cell_bits p bits positive within multiplied valid index
  have modulo := SchoofSubtractionRowWork.charge_of_sizes (cell multiplied index) p bits bits size (Nat.size_le.mpr within)
  have residue : ((cell multiplied index)%(p:Int)).natAbs.size ≤ bits :=
    Nat.size_le.mpr ((cell_nat_abs p _ (modulo_cell p positive _)).trans within)
  have small : (constant index).natAbs.size ≤ 1 := by
    unfold constant
    split <;> decide
  have compare := SchoofSubtractionRowWork.charge_of_sizes _ _ bits 1 residue small
  unfold checkCost checkBudget
  have equal : bits+bits+1=2*bits+1 := by omega
  have equal' : bits+1+1=bits+2 := by omega
  rw [equal] at modulo
  rw [equal'] at compare
  omega

def scanCost (p target : Nat) (multiplied : List Int) : Nat :=
  ((List.range target).map (checkCost p multiplied)).sum+1

theorem scan_cost_bound (p bits target : Nat) (positive : 0<p) (within : p<2^bits)
    (multiplied : List Int) (valid : Canonical p multiplied) :
    scanCost p target multiplied ≤ target*checkBudget bits+1 := by
  have all := SchoofSubtractionRowWork.sum_map_bound (List.range target) (checkCost p multiplied) (checkBudget bits)
    (by intro index _; exact check_cost_bound p bits positive within multiplied valid index)
  simpa only [scanCost,List.length_range] using Nat.add_le_add_right all 1

def positiveCost (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) : Nat :=
  let grown := SchoofNewtonCacheExecution.grow true p a target cache positive
  let inverse := grown.cache.take target
  SchoofNewtonCacheLifecycle.requestCost a target grown+productCost true p a inverse+
    scanCost p target (product true p a inverse)+a.length+8

def cost (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) : Nat :=
  if target=0 then 1 else positiveCost p a target cache positive

def budget (bits limit : Nat) : Nat :=
  limit.size*(stepBudget bits limit+3)+multiplicationBudget bits limit+limit*(checkBudget bits+3)+13

theorem positive_cost_bound (p bits limit : Nat) (positiveField : 0<p) (within : p<2^bits)
    (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache)
    (aBound : a.length ≤ limit) (targetBound : target ≤ limit) (cacheBound : cache.length ≤ limit) :
    positiveCost p a target cache positive ≤ budget bits limit := by
  let grown := SchoofNewtonCacheExecution.grow true p a target cache positive
  let inverse := grown.cache.take target
  have inverseLength : inverse.length=target := SchoofNewtonCacheExecution.returned_length true p a target cache positive
  have inverseValid : Canonical p inverse := take_canonical p _ target
    (SchoofNewtonCacheExecution.cache_canonical true p positiveField a target cache positive cacheValid)
  have inverseBound : inverse.length ≤ limit := by rw [inverseLength]; exact targetBound
  have grownWork := SchoofNewtonCacheExecution.logarithmic_cost true p bits limit positiveField within a target cache positive aValid cacheValid targetBound cacheBound
  have logarithm := Nat.mul_le_mul_right (stepBudget bits limit+3) (Nat.size_le_size targetBound)
  have requestWork : SchoofNewtonCacheLifecycle.requestCost a target grown ≤ limit.size*(stepBudget bits limit+3)+2*limit+4 := by
    unfold SchoofNewtonCacheLifecycle.requestCost
    dsimp only [grown] at *
    omega
  have multiply := product_cost_bound true p bits limit within a inverse aBound inverseBound aValid inverseValid
  have scan := scan_cost_bound p bits target positiveField within (product true p a inverse) (product_canonical p positiveField a inverse)
  have scanScale := Nat.mul_le_mul_right (checkBudget bits) targetBound
  change SchoofNewtonCacheLifecycle.requestCost a target grown+productCost true p a inverse+
    scanCost p target (product true p a inverse)+a.length+8 ≤ _
  unfold budget
  simp only [Nat.mul_add] at requestWork ⊢
  omega

theorem cost_bound (p bits limit : Nat) (positiveField : 0<p) (within : p<2^bits)
    (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache)
    (aBound : a.length ≤ limit) (targetBound : target ≤ limit) (cacheBound : cache.length ≤ limit) :
    cost p a target cache positive ≤ budget bits limit := by
  unfold cost
  split
  · unfold budget
    omega
  · exact positive_cost_bound p bits limit positiveField within a target cache positive aValid cacheValid aBound targetBound cacheBound

end Cryptopals.SchoofReverseInverseVerification
