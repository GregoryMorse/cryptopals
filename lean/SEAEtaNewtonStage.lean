import SEAEtaNewtonStageBounds
import SEAEtaNewtonDivision

set_option autoImplicit false

/-! One complete Newton stage: actual interleaved multiplication and
accumulation, allocation/range controls and eager division. Cost and output
height are unconditional on successful division. Failure retains every
product and the exact accepted coefficient prefix. -/
namespace Cryptopals.SEAEtaNewtonStage

open SchoofCrtStepWork SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonGeneration SEAEtaNewtonStageBounds

def setupCost (route : Route) (config : Config) (i : Nat) : Nat :=
  charge i 1+8+
    match route with
    | .series => 0
    | .polynomial => charge (weight config i) 1+4

def setupBudget (config : Config) : Nat := 2*(2*indexBits config+1)^2+12

structure Report where
  values : List Int
  failure : Option Nat
  checked : Nat
  work : Nat
  products : Nat
  writes : Nat

def compute (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) : Report :=
  let made := source context route config sums previous i i 1 (fun _ => 0)
  let totals := flat made.state (target route config i)
  let divided := SEAEtaNewtonDivision.compute context totals i
  ⟨divided.values,divided.failure,divided.checked,
    made.work+2*target route config i+4+setupCost route config i+divided.work,made.products,made.writes⟩

def stageBudget (context : Context) (route : Route) (config : Config) (i : Nat) : Nat :=
  budget context route config i i 1+accumulationBudget context route config i i 1+setupBudget config+
    SEAEtaNewtonDivision.budget context (target route config i) (totalBits context config i) config.stages.size

theorem complete_setup_cost (route : Route) (config : Config) (i : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) : setupCost route config i ≤ setupBudget config := by
  have iCap : i ≤ cap config := by dsimp only [cap]; omega
  have oneBits : (1 : Int).natAbs.size ≤ indexBits config := by dsimp only [indexBits]; simp
  have a := charge_bound i 1 (indexBits config) (counter_bits config i iCap) oneBits
  have b := charge_bound (weight config i) 1 (indexBits config) (counter_bits config _ (weight_inside config i domain stage)) oneBits
  cases route <;> dsimp only [setupCost,setupBudget] <;> omega

theorem totals_bounds (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat)
    (domain : Domain config) (stage : i ≤ config.stages)
    (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    Bounded (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i))
      (totalBits context config i) := by
  apply flat_bounds
  intro n _
  exact source_state_bits context route config sums previous i i 1 n domain stage (by omega) (by omega) hs hc

theorem complete_cost (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat)
    (domain : Domain config) (positive : 0 < i) (stage : i ≤ config.stages)
    (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    (compute context route config sums previous i).work ≤ stageBudget context route config i := by
  have made := complete_source_cost context route config sums previous i i 1 domain stage (by omega) (by omega) hs hc
  have setup := complete_setup_cost route config i domain stage
  have divided := SEAEtaNewtonDivision.complete_cost context
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i))
    i (totalBits context config i) config.stages.size positive (totals_bounds context route config sums previous i domain stage hs hc)
    (Nat.size_le_size stage)
  rw [flat_length] at divided
  dsimp only [compute,stageBudget]
  omega

theorem output_bounds (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat)
    (domain : Domain config) (positive : 0 < i) (stage : i ≤ config.stages)
    (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    Bounded (compute context route config sums previous i).values (coefficientBits context config i) := by
  have divided := SEAEtaNewtonDivision.output_bounds context
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i))
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i)).length
    i 0 (totalBits context config i) (totals_bounds context route config sums previous i domain stage hs hc)
  intro value member
  have bounded := divided value member
  cases mode : context.modulus with
  | none =>
      simp only [outputBits,mode,integer_total_bits context config i mode positive] at bounded
      simp only [coefficientBits,mode,SEAEtaNewtonHeights.coefficientBits]
      omega
  | some p => simpa only [coefficientBits,outputBits,mode] using bounded

theorem product_calls (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) :
    (compute context route config sums previous i).products=i := source_products_exact context route config sums previous i i 1 _

theorem writes_exact (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) :
    (compute context route config sums previous i).writes=cellCount route config i i 1 := source_writes_exact context route config sums previous i i 1 _

theorem successful_counts (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat)
    (accepted : (compute context route config sums previous i).failure=none) :
    (compute context route config sums previous i).checked=target route config i ∧
      (compute context route config sums previous i).values.length=target route config i := by
  have result := SEAEtaNewtonDivision.accepted_counts context
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i))
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i)).length i 0 accepted
  simpa only [compute,SEAEtaNewtonDivision.compute,flat_length] using result

theorem failure_counts (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i k : Nat)
    (failed : (compute context route config sums previous i).failure=some k) :
    k < target route config i ∧ (compute context route config sums previous i).checked=k+1 ∧
      (compute context route config sums previous i).values.length=k ∧
      (compute context route config sums previous i).products=i := by
  obtain ⟨before,bad,after,equal,position,checks,length,_,_⟩ := SEAEtaNewtonDivision.first_failure context
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i))
    (flat (source context route config sums previous i i 1 (fun _ => 0)).state (target route config i)).length i 0 k failed
  have sizes := congrArg List.length equal
  simp only [flat_length,List.length_append,List.length_cons,Nat.zero_add] at sizes position
  refine ⟨by omega,?_,?_,product_calls context route config sums previous i⟩
  · change (SEAEtaNewtonDivision.run context _ i _ 0).checked=k+1
    omega
  · change (SEAEtaNewtonDivision.run context _ i _ 0).values.length=k
    omega

theorem composite_acceptance (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i p : Nat)
    (mode : context.modulus=some p) (unit : i.Coprime p) :
    (compute context route config sums previous i).failure=none :=
  SEAEtaNewtonDivision.composite_acceptance context _ _ i 0 p mode unit

end Cryptopals.SEAEtaNewtonStage
