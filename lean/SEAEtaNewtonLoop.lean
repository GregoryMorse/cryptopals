import SEAEtaNewtonStage
import SEASeriesStreams

set_option autoImplicit false

/-! Complete outer Newton loops over a finite array-history view.
Appending a row stores it at the old length and preserves earlier rows.
Every stage calls the actual generated inner loop. A failed coefficient
stops the outer loop immediately, retaining prior costs and prefix data. -/
namespace Cryptopals.SEAEtaNewtonLoop

open SchoofCrtStepWork SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonGeneration

def store (previous : Nat→List Int) (index : Nat) (row : List Int) : Nat→List Int :=
  fun k => if k=index then row else previous k

def initialRow (route : Route) (config : Config) : List Int :=
  1::List.replicate (target route config 0-1) 0

def initialHistory (route : Route) (config : Config) : Nat→List Int :=
  fun k => if k=0 then initialRow route config else []

def controlCost (config : Config) (i : Nat) : Nat := charge i config.stages+4
def controlBudget (config : Config) : Nat := (2*indexBits config+1)^2+4
def appendCost (config : Config) (i : Nat) : Nat := config.stages+1+charge i 1+6
def appendBudget (config : Config) : Nat := config.stages+1+(2*indexBits config+1)^2+6
def finalCost (config : Config) (i : Nat) : Nat := charge i config.stages+1
def finalBudget (config : Config) : Nat := (2*indexBits config+1)^2+1

structure Report where
  history : Nat→List Int
  completed : Nat
  partialValues : List Int
  failure : Option (Nat×Nat)
  checked : Nat
  products : Nat
  writes : Nat
  attempted : Nat
  work : Nat

def run (context : Context) (route : Route) (config : Config) (sums : Nat→List Int) :
    Nat→Nat→(Nat→List Int)→Report
  | 0, i, previous => ⟨previous,i,[],none,0,0,0,0,finalCost config i⟩
  | count+1, i, previous =>
      let step := SEAEtaNewtonStage.compute context route config sums previous i
      match step.failure with
      | some k => ⟨previous,i,step.values,some (i,k),step.checked,step.products,step.writes,1,
          controlCost config i+step.work+1⟩
      | none =>
          let later := run context route config sums count (i+1) (store previous i step.values)
          { later with
            checked := step.checked+later.checked
            products := step.products+later.products
            writes := step.writes+later.writes
            attempted := later.attempted+1
            work := controlCost config i+step.work+appendCost config i+later.work }

def runBudget (context : Context) (route : Route) (config : Config) : Nat→Nat→Nat
  | 0, _ => finalBudget config
  | count+1, i => controlBudget config+SEAEtaNewtonStage.stageBudget context route config i+
      appendBudget config+runBudget context route config count (i+1)

def compute (context : Context) (route : Route) (config : Config) (sums : Nat→List Int) : Report :=
  let made := run context route config sums config.stages 1 (initialHistory route config)
  { made with work := made.work+2*(initialRow route config).length+8 }

def budget (context : Context) (route : Route) (config : Config) : Nat :=
  runBudget context route config config.stages 1+2*target route config 0+8

def matrix (report : Report) : List (List Int) := List.ofFn (fun k : Fin report.completed => report.history k)

theorem stored_row (previous : Nat→List Int) (index : Nat) (row : List Int) : store previous index row index=row := by
  simp only [store,↓reduceIte]

theorem earlier_rows (previous : Nat→List Int) (index k : Nat) (row : List Int) (before : k < index) :
    store previous index row k=previous k := by simp only [store,show k≠index by omega,↓reduceIte]

theorem history_store (context : Context) (config : Config) (previous : Nat→List Int) (i : Nat) (row : List Int)
    (history : HistoryBounded context config previous i) (next : Bounded row (coefficientBits context config i)) :
    HistoryBounded context config (store previous i row) (i+1) := by
  intro k inside
  by_cases equal : k=i
  · subst k; simpa only [stored_row] using next
  · rw [earlier_rows previous i k row (by omega)]
    exact history k (by omega)

theorem initial_length (route : Route) (config : Config) (domain : Domain config) :
    (initialRow route config).length=target route config 0 := by
  have positive := target_positive route config 0 domain
  simp only [initialRow,List.length_cons,List.length_replicate]
  omega

theorem initial_bounds (context : Context) (route : Route) (config : Config) :
    HistoryBounded context config (initialHistory route config) 1 := by
  intro k inside
  have zero : k=0 := by omega
  subst k
  change Bounded (initialRow route config) (coefficientBits context config 0)
  intro value member
  change value∈(1 : Int)::List.replicate (target route config 0-1) 0 at member
  rcases List.mem_cons.mp member with first | later
  · subst value
    simpa only [show (1 : Int).natAbs.size=1 by decide] using unit_base_bits context config
  · obtain ⟨_,equal⟩ := List.mem_replicate.mp later
    subst value
    simp

theorem complete_control_cost (config : Config) (i : Nat) (inside : i ≤ config.stages+1) :
    controlCost config i ≤ controlBudget config ∧ appendCost config i ≤ appendBudget config ∧
      finalCost config i ≤ finalBudget config := by
  have iCap : i ≤ cap config := by dsimp only [cap]; omega
  have nCap : config.stages ≤ cap config := by dsimp only [cap]; omega
  have oneBits : (1 : Int).natAbs.size ≤ indexBits config := by dsimp only [indexBits]; simp
  have a := charge_bound i config.stages (indexBits config) (counter_bits config i iCap) (counter_bits config _ nCap)
  have b := charge_bound i 1 (indexBits config) (counter_bits config i iCap) oneBits
  dsimp only [controlCost,controlBudget,appendCost,appendBudget,finalCost,finalBudget]
  exact ⟨by omega,by omega,by omega⟩

theorem budget_positive (context : Context) (route : Route) (config : Config) (count i : Nat) :
    1 ≤ runBudget context route config count i := by
  induction count generalizing i with
  | zero => dsimp only [runBudget,finalBudget]; omega
  | succ count ih => have later := ih (i+1); dsimp only [runBudget]; omega

theorem complete_run_cost (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (count i : Nat) (domain : Domain config) (positive : 0 < i) (range : i+count ≤ config.stages+1)
    (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    (run context route config sums count i previous).work ≤ runBudget context route config count i := by
  induction count generalizing i previous with
  | zero => exact (complete_control_cost config i (by omega)).2.2
  | succ count ih =>
      have stage : i ≤ config.stages := by omega
      let step := SEAEtaNewtonStage.compute context route config sums previous i
      have priced := SEAEtaNewtonStage.complete_cost context route config sums previous i domain positive stage hs hc
      have bounded := SEAEtaNewtonStage.output_bounds context route config sums previous i domain positive stage hs hc
      obtain ⟨control,append,_⟩ := complete_control_cost config i (by omega)
      cases failed : step.failure with
      | some k =>
          have tail := budget_positive context route config count (i+1)
          rw [run,failed]
          change controlCost config i+step.work+1 ≤ _
          dsimp only [runBudget]
          change step.work ≤ _ at priced
          omega
      | none =>
          have later := ih (i := i+1) (previous := store previous i step.values) (by omega) (by omega)
            (history_store context config previous i step.values hc bounded)
          rw [run,failed]
          change controlCost config i+step.work+appendCost config i+
            (run context route config sums count (i+1) (store previous i step.values)).work ≤ _
          dsimp only [runBudget]
          change step.work ≤ _ at priced
          omega

theorem complete_cost (context : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (domain : Domain config) (hs : SourcesBounded context config sums) :
    (compute context route config sums).work ≤ budget context route config := by
  have made := complete_run_cost context route config sums (initialHistory route config) config.stages 1
    domain (by omega) (by omega) hs (initial_bounds context route config)
  dsimp only [compute,budget]
  rw [initial_length route config domain]
  omega

theorem matrix_length (report : Report) : (matrix report).length=report.completed := List.length_ofFn

theorem matrix_coefficient (report : Report) (k : Nat) (inside : k < report.completed) :
    (matrix report).getD k []=report.history k := by
  rw [List.getD_eq_getElem _ _ (by rw [matrix_length]; exact inside)]
  exact List.getElem_ofFn _

theorem stopped_stage (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (count i k : Nat) (failed : (SEAEtaNewtonStage.compute context route config sums previous i).failure=some k) :
    (run context route config sums (count+1) i previous).failure=some (i,k) ∧
      (run context route config sums (count+1) i previous).history=previous ∧
      (run context route config sums (count+1) i previous).completed=i ∧
      (run context route config sums (count+1) i previous).attempted=1 ∧
      (run context route config sums (count+1) i previous).products=i ∧
      (run context route config sums (count+1) i previous).work=
        controlCost config i+(SEAEtaNewtonStage.compute context route config sums previous i).work+1 := by
  simp only [run,failed,SEAEtaNewtonStage.product_calls,and_self]

end Cryptopals.SEAEtaNewtonLoop
