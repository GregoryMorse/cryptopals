import SchoofNewtonCacheExecution

set_option autoImplicit false

/-! Persistent-cache request sessions, exact retained precision and
replies, hit costs, fresh reset and an amortized bound valid even for
arbitrarily small consecutive increases in requested precision. -/
namespace Cryptopals.SchoofNewtonCacheLifecycle

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofNewtonCanonicalStep SchoofNewtonStepWork SchoofNewtonCacheExecution SchoofNewtonInverse

def requestCost (a : List Int) (target : Nat) (report : SchoofNewtonCacheExecution.Report) : Nat :=
  report.cost+a.length+target+3

structure Report where
  cache : List Int
  widths : List Nat
  replies : List (List Int)
  cost : Nat

def requests (csharp : Bool) (p : Nat) (a : List Int) :
    List Nat → (cache : List Int) → (positive : 0<cache.length) → Report
  | [], cache, _ => ⟨cache,[],[],0⟩
  | target::rest, cache, positive =>
      let first := grow csharp p a target cache positive
      let later := requests csharp p a rest first.cache (by rw [length_exact]; omega)
      ⟨later.cache,first.widths++later.widths,(first.cache.take target)::later.replies,
        requestCost a target first+later.cost⟩

theorem schedule_exact (csharp : Bool) (p : Nat) (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length) :
    let report := requests csharp p a targets cache positive
    (⟨report.cache.length,report.widths⟩ : SchoofNewtonPrecisionWork.Report)=
      SchoofNewtonPrecisionWork.many targets cache.length positive := by
  induction targets generalizing cache with
  | nil => rfl
  | cons target rest ih =>
      let first := grow csharp p a target cache positive
      have nextPositive : 0<first.cache.length := by dsimp only [first]; rw [length_exact]; omega
      have next := ih first.cache nextPositive
      have firstSchedule := SchoofNewtonCacheExecution.schedule_exact csharp p a target cache positive
      have firstLength := congrArg SchoofNewtonPrecisionWork.Report.final firstSchedule
      have firstWidths := congrArg SchoofNewtonPrecisionWork.Report.widths firstSchedule
      dsimp only at firstLength firstWidths
      simp only [requests,SchoofNewtonPrecisionWork.many]
      have joined := congrArg (fun report : SchoofNewtonPrecisionWork.Report =>
        (⟨report.final,first.widths++report.widths⟩ : SchoofNewtonPrecisionWork.Report)) next
      dsimp only [first] at joined
      simpa only [firstLength,firstWidths] using joined

theorem final_length (csharp : Bool) (p : Nat) (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length) :
    (requests csharp p a targets cache positive).cache.length=targets.foldl max cache.length := by
  have schedule := congrArg SchoofNewtonPrecisionWork.Report.final (schedule_exact csharp p a targets cache positive)
  exact schedule.trans (SchoofNewtonPrecisionWork.many_final targets cache.length positive)

theorem updates_telescope (csharp : Bool) (p : Nat) (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length) :
    (requests csharp p a targets cache positive).widths.length ≤
      (requests csharp p a targets cache positive).cache.length-cache.length := by
  have schedule := schedule_exact csharp p a targets cache positive
  have final := congrArg SchoofNewtonPrecisionWork.Report.final schedule
  have widths := congrArg SchoofNewtonPrecisionWork.Report.widths schedule
  simpa only [← final,← widths] using SchoofNewtonPrecisionWork.many_rounds_telescope targets cache.length positive

theorem canonical_cache (csharp : Bool) (p : Nat) (fieldPositive : 0<p) (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length) (valid : Canonical p cache) :
    Canonical p (requests csharp p a targets cache positive).cache := by
  induction targets generalizing cache with
  | nil => exact valid
  | cons target rest ih => exact ih _ _ (cache_canonical csharp p fieldPositive a target cache positive valid)

theorem reciprocal_cache (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p a*denote p cache) :
    let final := (requests csharp p a targets cache positive).cache
    (X : Polynomial (ZMod p))^final.length ∣ 1-denote p a*denote p final := by
  induction targets generalizing cache with
  | nil => exact correct
  | cons target rest ih => exact ih _ _ (reciprocal csharp p a target cache positive correct)

theorem replies_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (targets : List Nat)
    (cache : List Int) (positive : 0<cache.length) (valid : Canonical p cache)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p a*denote p cache) :
    List.Forall₂ (fun target reply => reply.length=target ∧ Canonical p reply ∧
      (X : Polynomial (ZMod p))^target ∣ 1-denote p a*denote p reply)
      targets (requests csharp p a targets cache positive).replies := by
  have fieldPositive := (Fact.out : Nat.Prime p).pos
  induction targets generalizing cache with
  | nil => exact List.Forall₂.nil
  | cons target rest ih =>
      have grownValid := cache_canonical csharp p fieldPositive a target cache positive valid
      have grownCorrect := reciprocal csharp p a target cache positive correct
      apply List.Forall₂.cons
      · exact ⟨returned_length csharp p a target cache positive,take_canonical p _ target grownValid,
          returned_reciprocal csharp p a target cache positive correct⟩
      · exact ih _ _ grownValid grownCorrect

theorem cost_by_updates (csharp : Bool) (p bits limit : Nat) (fieldPositive : 0<p) (within : p<2^bits)
    (a : List Int) (targets : List Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache)
    (cacheBound : cache.length ≤ limit) (targetsBound : ∀ target ∈ targets, target ≤ limit) :
    let report := requests csharp p a targets cache positive
    report.cost ≤ report.widths.length*(stepBudget bits limit+3)+targets.length*(a.length+limit+4) := by
  induction targets generalizing cache with
  | nil => simp only [requests,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons target rest ih =>
      have targetBound := targetsBound target List.mem_cons_self
      have firstCost := cost_by_rounds csharp p bits limit fieldPositive within a target cache positive aValid cacheValid targetBound cacheBound
      have nextValid := cache_canonical csharp p fieldPositive a target cache positive cacheValid
      have nextBound : (grow csharp p a target cache positive).cache.length ≤ limit := by rw [length_exact]; omega
      have laterCost := ih _ (by rw [length_exact]; omega) nextValid nextBound (fun next member => targetsBound next (List.mem_cons_of_mem target member))
      simp only [requests,requestCost,List.length_append,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem amortized_cost (csharp : Bool) (p bits limit : Nat) (fieldPositive : 0<p) (within : p<2^bits)
    (a : List Int) (targets : List Nat) (cache : List Int) (positive : 0<cache.length)
    (aValid : Canonical p a) (cacheValid : Canonical p cache)
    (cacheBound : cache.length ≤ limit) (targetsBound : ∀ target ∈ targets, target ≤ limit) :
    (requests csharp p a targets cache positive).cost ≤
      (limit-cache.length)*(stepBudget bits limit+3)+targets.length*(a.length+limit+4) := by
  have actual := cost_by_updates csharp p bits limit fieldPositive within a targets cache positive aValid cacheValid cacheBound targetsBound
  have schedule := schedule_exact csharp p a targets cache positive
  have final := congrArg SchoofNewtonPrecisionWork.Report.final schedule
  have widths := congrArg SchoofNewtonPrecisionWork.Report.widths schedule
  have bounded := SchoofNewtonPrecisionWork.many_widths_bounded targets cache.length limit positive cacheBound targetsBound
  have count := updates_telescope csharp p a targets cache positive
  have finalBound : (requests csharp p a targets cache positive).cache.length ≤ limit := final.trans_le bounded.1
  have multiply := Nat.mul_le_mul_right (stepBudget bits limit+3)
    (show (requests csharp p a targets cache positive).widths.length ≤ limit-cache.length by omega)
  omega

theorem hit_cost (csharp : Bool) (p : Nat) (a : List Int) (target : Nat) (cache : List Int) (positive : 0<cache.length)
    (hit : target ≤ cache.length) : requestCost a target (grow csharp p a target cache positive)=a.length+target+4 := by
  rw [SchoofNewtonCacheExecution.hit_exact csharp p a target cache positive hit]
  unfold requestCost
  dsimp only
  omega

theorem fresh_reciprocal (p : Nat) [Fact (Nat.Prime p)] (a : List Int) (constantOne : (denote p a).coeff 0=1) :
    (X : Polynomial (ZMod p))^1 ∣ 1-denote p a*denote p [1] := by
  have initial := initial_precision (denote p a) constantOne
  simpa [denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty] using initial

theorem reset_reciprocal (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    (X : Polynomial (ZMod p))^1 ∣ 1-denote p (initial ++ [1]).reverse*denote p [1] := by
  apply fresh_reciprocal p
  rw [coefficient_cell]
  simp [List.reverse_append,cell,SchoofPolynomialArithmeticWork.lookup]

end Cryptopals.SchoofNewtonCacheLifecycle
