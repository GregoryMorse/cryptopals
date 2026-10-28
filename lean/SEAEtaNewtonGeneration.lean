import SEAEtaNewtonLayout
import SEAEtaNewtonProducts

set_option autoImplicit false

/-! Actual product generation interleaved with source-order writes.
The prepared matrix is a denotational view, not supplied values or fees.
The coupling proves the same state, work and counts without evaluating a
second preparation in the modeled source program. -/
namespace Cryptopals.SEAEtaNewtonGeneration

open SEASeriesReductionWork SEAEtaNewtonLayout

abbrev Product := SEAEtaNewtonProducts.Product

def one (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i j : Nat) :
    SEASeriesMultiplyWork.Report :=
  SEASeriesMultiplyWork.multiply context (sums j) (previous (i-j)) (retained route config i j)

def product (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i j : Nat) : Product :=
  ⟨(one context route config sums previous i j).values,shift route config i j⟩

structure Prepared where
  products : List Product
  work : Nat

def prepare (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) : Nat→Nat→Prepared
  | 0, start => ⟨[],finalCost i start⟩
  | count+1, start =>
      let made := one context route config sums previous i start
      let later := prepare context route config sums previous i count (start+1)
      ⟨⟨made.values,shift route config i start⟩::later.products,
        made.work+controls route config i start+later.work⟩

structure Accumulated where
  state : Nat→Int
  work : Nat
  writes : Nat
  products : Nat

def source (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) :
    Nat→Nat→(Nat→Int)→Accumulated
  | 0, start, incoming => ⟨incoming,finalCost i start+1,0,0⟩
  | count+1, start, incoming =>
      let made := one context route config sums previous i start
      let written := SEAEtaNewtonWrite.run (shift route config i start) made.values.length made.values 0 incoming
      let later := source context route config sums previous i count (start+1) written.state
      ⟨later.state,made.work+controls route config i start+written.work+8+later.work,
        written.writes+later.writes,later.products+1⟩

def cellCount (route : Route) (config : Config) (i : Nat) : Nat→Nat→Nat
  | 0, _ => 0
  | count+1, start => retained route config i start+cellCount route config i count (start+1)

def budget (context : Context) (route : Route) (config : Config) (i : Nat) : Nat→Nat→Nat
  | 0, _ => finalBudget config
  | count+1, start =>
      SEASeriesMultiplyWork.budget context (sourceBits context config start)
        (coefficientBits context config (i-start)) (retained route config i start)+
        controlBudget config+budget context route config i count (start+1)

theorem prepared_length (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) :
    (prepare context route config sums previous i count start).products.length=count := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih => simp only [prepare,List.length_cons,ih]

theorem prepared_cells (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) :
    SEAEtaNewtonProducts.cells (prepare context route config sums previous i count start).products=
      cellCount route config i count start := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih =>
      have later := ih (start+1)
      dsimp only [SEAEtaNewtonProducts.cells] at later
      simp only [prepare,SEAEtaNewtonProducts.cells,List.map_cons,List.sum_cons,one,
        SEASeriesMultiplyWork.result_length,cellCount,later]

theorem prepared_member (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (entry : Product)
    (member : entry∈(prepare context route config sums previous i count start).products) :
    ∃ j,start ≤ j ∧ j < start+count ∧ entry=product context route config sums previous i j := by
  induction count generalizing start with
  | zero => cases member
  | succ count ih =>
      change entry∈product context route config sums previous i start::
        (prepare context route config sums previous i count (start+1)).products at member
      rcases List.mem_cons.mp member with first | later
      · exact ⟨start,Nat.le_refl _,by omega,first⟩
      · obtain ⟨j,lo,hi,equal⟩ := ih (start+1) later
        exact ⟨j,by omega,by omega,equal⟩

theorem prepared_index (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start index : Nat) (inside : index < count) :
    (prepare context route config sums previous i count start).products.getD index ⟨[],0⟩=
      product context route config sums previous i (start+index) := by
  induction count generalizing start index with
  | zero => omega
  | succ count ih =>
      cases index with
      | zero => simp only [prepare,List.getD_cons_zero,Nat.add_zero,product]
      | succ index =>
          change (prepare context route config sums previous i count (start+1)).products.getD index ⟨[],0⟩=_
          have earlier := ih (start+1) index (by omega)
          simpa only [Nat.add_assoc,Nat.add_left_comm,Nat.add_comm] using earlier

theorem source_state_coupling (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (incoming : Nat→Int) :
    (source context route config sums previous i count start incoming).state=
      (SEAEtaNewtonProducts.run (prepare context route config sums previous i count start).products incoming).state := by
  induction count generalizing start incoming with
  | zero => rfl
  | succ count ih =>
      let made := one context route config sums previous i start
      let written := SEAEtaNewtonWrite.run (shift route config i start) made.values.length made.values 0 incoming
      change (source context route config sums previous i count (start+1) written.state).state=
        (SEAEtaNewtonProducts.run (prepare context route config sums previous i count (start+1)).products written.state).state
      exact ih (start+1) written.state

theorem source_cost_coupling (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (incoming : Nat→Int) :
    (source context route config sums previous i count start incoming).work=
      (prepare context route config sums previous i count start).work+
        (SEAEtaNewtonProducts.run (prepare context route config sums previous i count start).products incoming).work := by
  induction count generalizing start incoming with
  | zero => rfl
  | succ count ih =>
      let made := one context route config sums previous i start
      let written := SEAEtaNewtonWrite.run (shift route config i start) made.values.length made.values 0 incoming
      have later := ih (start+1) written.state
      change made.work+controls route config i start+written.work+8+
          (source context route config sums previous i count (start+1) written.state).work=
        (made.work+controls route config i start+(prepare context route config sums previous i count (start+1)).work)+
          (written.work+8+(SEAEtaNewtonProducts.run (prepare context route config sums previous i count (start+1)).products written.state).work)
      omega

theorem source_products_exact (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (incoming : Nat→Int) :
    (source context route config sums previous i count start incoming).products=count := by
  induction count generalizing start incoming with
  | zero => rfl
  | succ count ih => simp only [source,ih]

theorem source_writes_exact (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (incoming : Nat→Int) :
    (source context route config sums previous i count start incoming).writes=cellCount route config i count start := by
  induction count generalizing start incoming with
  | zero => rfl
  | succ count ih =>
      simp only [source,SEAEtaNewtonWrite.writes_exact,one,SEASeriesMultiplyWork.result_length,ih,cellCount]

def SourcesBounded (context : Context) (config : Config) (sums : Nat→List Int) : Prop :=
  ∀ j,0 < j → j ≤ config.stages → Bounded (sums j) (sourceBits context config j)

def HistoryBounded (context : Context) (config : Config) (previous : Nat→List Int) (i : Nat) : Prop :=
  ∀ k < i,Bounded (previous k) (coefficientBits context config k)

theorem complete_preparation_cost (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (positive : 0 < start)
    (range : start+count ≤ i+1) (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    (prepare context route config sums previous i count start).work ≤ budget context route config i count start := by
  induction count generalizing start with
  | zero => exact complete_final_control config i start stage (by omega)
  | succ count ih =>
      have within : start ≤ i := by omega
      have made := SEASeriesMultiplyWork.complete_cost context (sums start) (previous (i-start))
        (sourceBits context config start) (coefficientBits context config (i-start)) (retained route config i start)
        (hs start positive (by omega)) (hc (i-start) (previous_index i start positive within))
      have controlled := complete_controls route config i start domain stage within
      have later := ih (start+1) (by omega) (by omega)
      simp only [prepare,budget,one] at *
      omega

end Cryptopals.SEAEtaNewtonGeneration
