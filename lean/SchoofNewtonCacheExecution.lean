import SchoofNewtonStepWork

set_option autoImplicit false

/-! The literal positive-length reciprocal cache loop, with its computed
width trace, reached arrays and arithmetic cost. The returned cache is
retained in full even when a request asks for a shorter prefix. -/
namespace Cryptopals.SchoofNewtonCacheExecution

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofNewtonStepWork SchoofNewtonInverse SchoofNewtonListBridge

structure Report where
  cache : List Int
  widths : List Nat
  states : List (List Int)
  cost : Nat

def grow (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) : Report :=
  if more : cache.length<target then
    let width := min (2*cache.length) target
    have widthPositive : 0<width := by dsimp only [width]; omega
    let updated := step csharp p a cache width
    have nextLength : updated.length=width := step_length csharp p a cache width positive widthPositive
    let later := grow csharp p a target updated (by rw [nextLength]; exact widthPositive)
    ⟨later.cache,width::later.widths,cache::later.states,later.cost+stepCost csharp p a cache width+3⟩
  else ⟨cache,[],[cache],1⟩
termination_by target-cache.length
decreasing_by rw [nextLength]; dsimp only [width]; omega

theorem schedule_exact (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) :
    let report := grow csharp p a target cache positive
    (⟨report.cache.length,report.widths⟩ : SchoofNewtonPrecisionWork.Report)=
      SchoofNewtonPrecisionWork.grow target cache.length positive := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      rw [SchoofNewtonPrecisionWork.grow]
      simp only [more,↓reduceDIte]
      have next : (⟨later.cache.length,later.widths⟩ : SchoofNewtonPrecisionWork.Report)=
          SchoofNewtonPrecisionWork.grow target width widthPositive := by simpa only [nextLength] using ih
      exact congrArg (fun report : SchoofNewtonPrecisionWork.Report => (⟨report.final,width::report.widths⟩ : SchoofNewtonPrecisionWork.Report)) next
  | case2 cache positive more =>
      rw [SchoofNewtonPrecisionWork.hit_exact target cache.length positive (by omega)]

theorem length_exact (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) :
    (grow csharp p a target cache positive).cache.length=max cache.length target := by
  have schedule := congrArg SchoofNewtonPrecisionWork.Report.final (schedule_exact csharp p a target cache positive)
  exact schedule.trans (SchoofNewtonPrecisionWork.final_exact target cache.length positive)

theorem widths_exact (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) :
    (grow csharp p a target cache positive).widths=(SchoofNewtonPrecisionWork.grow target cache.length positive).widths :=
  congrArg SchoofNewtonPrecisionWork.Report.widths (schedule_exact csharp p a target cache positive)

theorem hit_exact (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (hit : target ≤ cache.length) : grow csharp p a target cache positive=⟨cache,[],[cache],1⟩ := by
  rw [grow]
  simp only [show ¬cache.length<target by omega,↓reduceDIte]

theorem cache_canonical (csharp : Bool) (p : Nat) (fieldPositive : 0<p) (a : List Int) (target : Nat)
    (cache : List Int) (positive : 0<cache.length) (valid : Canonical p cache) :
    Canonical p (grow csharp p a target cache positive).cache := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih => exact ih (step_canonical csharp p fieldPositive a cache width)
  | case2 => exact valid

theorem states_canonical (csharp : Bool) (p : Nat) (fieldPositive : 0<p) (a : List Int) (target : Nat)
    (cache : List Int) (positive : 0<cache.length) (valid : Canonical p cache) :
    ∀ values ∈ (grow csharp p a target cache positive).states, Canonical p values := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      intro values member
      rcases List.mem_cons.mp member with first | rest
      · subst values; exact valid
      · exact ih (step_canonical csharp p fieldPositive a cache width) values rest
  | case2 => intro values member; exact List.mem_singleton.mp member ▸ valid

theorem states_lengths (csharp : Bool) (p : Nat) (a : List Int) (target limit : Nat)
    (cache : List Int) (positive : 0<cache.length) (cacheBound : cache.length ≤ limit) (targetBound : target ≤ limit) :
    ∀ values ∈ (grow csharp p a target cache positive).states, 0<values.length ∧ values.length ≤ limit := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      intro values member
      rcases List.mem_cons.mp member with first | rest
      · subst values; exact ⟨positive,cacheBound⟩
      · exact ih (by rw [nextLength]; dsimp only [width]; omega) values rest
  | case2 cache positive more => intro values member; exact List.mem_singleton.mp member ▸ ⟨positive,cacheBound⟩

theorem states_count (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) :
    let report := grow csharp p a target cache positive
    report.states.length=report.widths.length+1 := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      dsimp only [later] at *
      simp only [List.length_cons]
      omega
  | case2 => rfl

theorem reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (target : Nat)
    (cache : List Int) (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p a*denote p cache) :
    let report := grow csharp p a target cache positive
    (X : Polynomial (ZMod p))^report.cache.length ∣ 1-denote p a*denote p report.cache := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      have next := step_precision csharp p a cache width (min_le_left _ _) correct
      exact ih (by rw [nextLength]; exact next)
  | case2 => exact correct

def returned (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) : List Int :=
  (grow csharp p a target cache positive).cache.take target

theorem returned_length (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length) :
    (returned csharp p a target cache positive).length=target := by
  simp only [returned,List.length_take,length_exact]
  omega

theorem returned_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (target : Nat)
    (cache : List Int) (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p a*denote p cache) :
    (X : Polynomial (ZMod p))^target ∣ 1-denote p a*denote p (returned csharp p a target cache positive) := by
  have actual := reciprocal csharp p a target cache positive correct
  have finalLength := length_exact csharp p a target cache positive
  unfold returned
  rw [take_denotation]
  exact reciprocal_truncate (denote p a) (denote p (grow csharp p a target cache positive).cache)
    (grow csharp p a target cache positive).cache.length target (by omega) actual

theorem cost_by_rounds (csharp : Bool) (p bits limit : Nat) (fieldPositive : 0<p) (within : p<2^bits)
    (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache) (targetBound : target ≤ limit) (cacheBound : cache.length ≤ limit) :
    let report := grow csharp p a target cache positive
    report.cost ≤ report.widths.length*(stepBudget bits limit+3)+1 := by
  fun_induction grow csharp p a target cache positive with
  | case1 cache positive more width widthPositive updated nextLength later ih =>
      have widthBound : width ≤ limit := (min_le_right _ _).trans targetBound
      have stepBound := step_cost_bound csharp p bits limit fieldPositive within a cache width widthBound cacheBound aValid cacheValid
      have laterBound := ih (step_canonical csharp p fieldPositive a cache width) (by rw [nextLength]; exact widthBound)
      dsimp only [later] at *
      simp only [List.length_cons,Nat.add_mul,Nat.one_mul]
      omega
  | case2 => simp only [List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]

theorem logarithmic_cost (csharp : Bool) (p bits limit : Nat) (fieldPositive : 0<p) (within : p<2^bits)
    (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache) (targetBound : target ≤ limit) (cacheBound : cache.length ≤ limit) :
    (grow csharp p a target cache positive).cost ≤ target.size*(stepBudget bits limit+3)+1 := by
  have actual := cost_by_rounds csharp p bits limit fieldPositive within a target cache positive aValid cacheValid targetBound cacheBound
  have count := SchoofNewtonPrecisionWork.rounds_logarithmic target cache.length positive
  rw [← widths_exact csharp p a target cache positive] at count
  have multiply := Nat.mul_le_mul_right (stepBudget bits limit+3) count
  omega

end Cryptopals.SchoofNewtonCacheExecution
