import SEAEtaNewtonLoop

set_option autoImplicit false

/-! Exact complete-loop and first-failure counts. In a failing stage every
product has already been generated, while eager division stops at the
first rejected cell. No later stage contributes work or output rows. -/
namespace Cryptopals.SEAEtaNewtonLoopCounts

open SEAEtaNewtonLayout SEAEtaNewtonLoop

def productCount : Nat→Nat→Nat
  | 0, _ => 0
  | count+1, start => start+productCount count (start+1)

def checkedCount (route : Route) (config : Config) : Nat→Nat→Nat
  | 0, _ => 0
  | count+1, start => target route config start+checkedCount route config count (start+1)

theorem product_count_twice (count start : Nat) :
    2*productCount count start=count*(2*start+count-1) := by
  induction count generalizing start with
  | zero => simp only [productCount,Nat.mul_zero,Nat.zero_mul]
  | succ count ih =>
      have later := ih (start+1)
      have left : 2*(start+1)+count-1=2*start+count+1 := by omega
      have right : 2*start+(count+1)-1=2*start+count := by omega
      rw [left] at later
      simp only [productCount,right]
      nlinarith

theorem retained_checked_count (config : Config) (count start : Nat) :
    checkedCount .series config count start=count*config.precision := by
  induction count generalizing start with
  | zero => simp only [checkedCount,Nat.zero_mul]
  | succ count ih => simp only [checkedCount,target,ih,Nat.add_mul,Nat.one_mul]; omega

theorem attempted_bound (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i : Nat) :
    (run context route config sums count i previous).attempted ≤ count := by
  induction count generalizing i previous with
  | zero => simp only [run,le_refl]
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some k => simp only [run,first]; omega
      | none =>
          have later := ih (i := i+1) (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)
          simp only [run,first]
          omega

theorem successful_counts (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i : Nat)
    (accepted : (run context route config sums count i previous).failure=none) :
    (run context route config sums count i previous).completed=i+count ∧
      (run context route config sums count i previous).attempted=count ∧
      (run context route config sums count i previous).products=productCount count i ∧
      (run context route config sums count i previous).checked=checkedCount route config count i ∧
      (run context route config sums count i previous).partialValues=[] := by
  induction count generalizing i previous with
  | zero => simp only [run,Nat.add_zero,productCount,checkedCount,and_self]
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some k =>
          rw [run,first] at accepted
          cases accepted
      | none =>
          have laterAccepted : (run context route config sums count (i+1)
              (store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)).failure=none := by
            simpa only [run,first] using accepted
          obtain ⟨completed,attempted,products,checks,partialRow⟩ := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values) laterAccepted
          have stageChecks := (SEAEtaNewtonStage.successful_counts context route config sums previous i first).1
          simp only [run,first]
          refine ⟨by omega,by omega,?_,?_,partialRow⟩
          · rw [SEAEtaNewtonStage.product_calls,products,productCount]
          · rw [stageChecks,checks,checkedCount]

theorem failure_counts (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i stage cell : Nat)
    (failed : (run context route config sums count i previous).failure=some (stage,cell)) :
    i ≤ stage ∧ stage < i+count ∧ cell < target route config stage ∧
      (run context route config sums count i previous).completed=stage ∧
      (run context route config sums count i previous).attempted=stage-i+1 ∧
      (run context route config sums count i previous).products=productCount (stage-i+1) i ∧
      (run context route config sums count i previous).checked=checkedCount route config (stage-i) i+cell+1 ∧
      (run context route config sums count i previous).partialValues.length=cell := by
  induction count generalizing i previous with
  | zero => cases failed
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some k =>
          rw [run,first] at failed
          have pair := Option.some.inj failed
          have iEq : i=stage := congrArg Prod.fst pair
          have kEq : k=cell := congrArg Prod.snd pair
          subst stage
          subst cell
          obtain ⟨inside,checks,partialRow,products⟩ := SEAEtaNewtonStage.failure_counts context route config sums previous i k first
          simp only [run,first,Nat.sub_self,Nat.zero_add,productCount,checkedCount,checks,partialRow,products,Nat.add_zero]
          exact ⟨Nat.le_refl _,by omega,inside,True.intro,True.intro,True.intro,True.intro,True.intro⟩
      | none =>
          have laterFailed : (run context route config sums count (i+1)
              (store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values)).failure=some (stage,cell) := by
            simpa only [run,first] using failed
          obtain ⟨lo,hi,inside,completed,attempted,products,checks,partialRow⟩ := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values) laterFailed
          have stageChecks := (SEAEtaNewtonStage.successful_counts context route config sums previous i first).1
          have difference : stage-i=(stage-(i+1))+1 := by omega
          simp only [run,first,SEAEtaNewtonStage.product_calls,completed,attempted,products,checks,partialRow,stageChecks]
          refine ⟨by omega,by omega,inside,True.intro,by omega,?_,?_,True.intro⟩
          · rw [difference]
            rfl
          · rw [difference,checkedCount]
            omega

theorem complete_success_counts (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums : Nat→List Int) (accepted : (compute context route config sums).failure=none) :
    (compute context route config sums).completed=config.stages+1 ∧
      (compute context route config sums).attempted=config.stages ∧
      2*(compute context route config sums).products=config.stages*(config.stages+1) ∧
      (compute context route config sums).checked=checkedCount route config config.stages 1 := by
  obtain ⟨completed,attempted,products,checks,_⟩ := successful_counts context route config sums
    (initialHistory route config) config.stages 1 accepted
  have triangular := product_count_twice config.stages 1
  refine ⟨?_,attempted,?_,checks⟩
  · change (run context route config sums config.stages 1 (initialHistory route config)).completed=config.stages+1
    omega
  · change 2*(run context route config sums config.stages 1 (initialHistory route config)).products=_
    rw [products]
    have bound : 2*1+config.stages-1=config.stages+1 := by omega
    simpa only [bound] using triangular

theorem complete_failure_counts (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums : Nat→List Int) (stage cell : Nat) (failed : (compute context route config sums).failure=some (stage,cell)) :
    0 < stage ∧ stage ≤ config.stages ∧ cell < target route config stage ∧
      (compute context route config sums).completed=stage ∧
      (compute context route config sums).attempted=stage ∧
      2*(compute context route config sums).products=stage*(stage+1) ∧
      (compute context route config sums).checked=checkedCount route config (stage-1) 1+cell+1 ∧
      (compute context route config sums).partialValues.length=cell := by
  obtain ⟨lo,hi,inside,completed,attempted,products,checks,partialRow⟩ := failure_counts context route config sums
    (initialHistory route config) config.stages 1 stage cell failed
  have steps : stage-1+1=stage := by omega
  have triangular := product_count_twice stage 1
  refine ⟨by omega,by omega,inside,completed,?_,?_,checks,partialRow⟩
  · change (run context route config sums config.stages 1 (initialHistory route config)).attempted=stage
    simpa only [steps] using attempted
  · change 2*(run context route config sums config.stages 1 (initialHistory route config)).products=_
    rw [products,steps]
    have bound : 2*1+stage-1=stage+1 := by omega
    simpa only [bound] using triangular

theorem earlier_preserved (context : SEASeriesReductionWork.Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i k : Nat) (before : k < i) :
    (run context route config sums count i previous).history k=previous k := by
  induction count generalizing i previous with
  | zero => rfl
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some cell => simp only [run,first]
      | none =>
          have later := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values) (by omega)
          simpa only [run,first,earlier_rows previous i k _ before] using later

theorem source_read_indices (config : Config) (rows : List (List Int)) (i j : Nat)
    (allocated : config.stages < rows.length) (stage : i ≤ config.stages) (positive : 0 < j) (within : j ≤ i) :
    j < rows.length ∧ i-j < i := by omega

theorem native_indices (route : Route) (config : Config) (i j k limit : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (within : j ≤ i)
    (cell : k < retained route config i j) (counters : config.stages+1 ≤ limit) (arrays : config.precision ≤ limit) :
    i+1 ≤ limit ∧ j+1 ≤ limit ∧ target route config i ≤ limit ∧ retained route config i j ≤ limit ∧
      k+shift route config i j < target route config i ∧ k+shift route config i j < limit ∧
      (i : Int)-(j : Int)=((i-j : Nat) : Int) := by
  have shape := retained_domain route config i j domain stage within
  have targetBound := target_inside route config i domain stage
  have difference : (i : Int)-(j : Int)=((i-j : Nat) : Int) := (Nat.cast_sub within).symm
  exact ⟨by omega,by omega,by omega,by omega,by omega,by omega,difference⟩

end Cryptopals.SEAEtaNewtonLoopCounts
