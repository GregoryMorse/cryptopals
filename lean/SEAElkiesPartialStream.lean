import SEAElkiesPartialStep

set_option autoImplicit false

/-! The ordered arithmetic stream of a sparse partial. Cell lists are a
specification view of the original nested arrays, not an eager array of
prepared terms. Each selected term is computed once and immediately added
to the actual preceding accumulator. Source loop/guard prices are separate. -/
namespace Cryptopals.SEAElkiesPartialStream

open SEAElkiesPartialStep

structure Cell where
  i : Nat
  j : Nat
  coefficient : Int

structure Config where
  reduced : Bool
  csharp : Bool
  p : Nat
  x : Int
  y : Int
  dx : Nat
  dy : Nat

structure Bounds where
  rows : Nat
  columns : Nat
  coefficientBits : Nat
  xBits : Nat
  yBits : Nat

abbrev Selected (config : Config) (cell : Cell) : Prop :=
  config.dx ≤ cell.i ∧ config.dy ≤ cell.j ∧ cell.coefficient ≠ 0

def Bounded (cells : List Cell) (bounds : Bounds) : Prop :=
  ∀ cell∈cells,cell.i ≤ bounds.rows ∧ cell.j ≤ bounds.columns ∧ cell.coefficient.natAbs.size ≤ bounds.coefficientBits

def InputsBounded (config : Config) (bounds : Bounds) : Prop :=
  config.x.natAbs.size ≤ bounds.xBits ∧ config.y.natAbs.size ≤ bounds.yBits

def term (config : Config) (cell : Cell) : SEAFieldScalarWork.Report :=
  SEAElkiesMonomialWork.compute config.reduced config.csharp config.p cell.coefficient config.x config.y
    cell.i cell.j config.dx config.dy

def termBits (config : Config) (bounds : Bounds) : Nat :=
  SEAElkiesMonomialScale.height bounds.coefficientBits bounds.rows bounds.columns config.dx config.dy+2*config.p.size

def termBudget (config : Config) (bounds : Bounds) : Nat :=
  SEAElkiesMonomialWork.budget config.reduced config.p bounds.coefficientBits bounds.xBits bounds.yBits
    bounds.rows bounds.columns config.dx config.dy

def termMeaning (config : Config) (cell : Cell) : ZMod config.p :=
  (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j config.dx config.dy : ZMod config.p)*
    (config.x : ZMod config.p)^(cell.i-config.dx)*(config.y : ZMod config.p)^(cell.j-config.dy)

theorem term_bits (config : Config) (bounds : Bounds) (cell : Cell) (positive : 0 < config.p)
    (bounded : cell.i ≤ bounds.rows ∧ cell.j ≤ bounds.columns ∧ cell.coefficient.natAbs.size ≤ bounds.coefficientBits)
    (selected : Selected config cell) : (term config cell).value.natAbs.size ≤ termBits config bounds :=
  SEAElkiesMonomialWork.result_bits config.reduced config.csharp config.p bounds.coefficientBits bounds.rows bounds.columns
    config.dx config.dy cell.i cell.j positive cell.coefficient config.x config.y bounded.1 bounded.2.1
    (selected.1.trans bounded.1) (selected.2.1.trans bounded.2.1) bounded.2.2

theorem term_cost (config : Config) (bounds : Bounds) (cell : Cell) (positive : 0 < config.p)
    (inputs : InputsBounded config bounds)
    (bounded : cell.i ≤ bounds.rows ∧ cell.j ≤ bounds.columns ∧ cell.coefficient.natAbs.size ≤ bounds.coefficientBits)
    (selected : Selected config cell) : (term config cell).work ≤ termBudget config bounds :=
  SEAElkiesMonomialWork.complete_cost config.reduced config.csharp config.p bounds.coefficientBits bounds.xBits bounds.yBits
    bounds.rows bounds.columns config.dx config.dy cell.i cell.j positive cell.coefficient config.x config.y
    bounded.1 bounded.2.1 (selected.1.trans bounded.1) (selected.2.1.trans bounded.2.1) bounded.2.2 inputs.1 inputs.2

theorem term_canonical (config : Config) (cell : Cell) (positive : 0 < config.p) (field : config.reduced=true) :
    0 ≤ (term config cell).value ∧ (term config cell).value < config.p := by
  unfold term
  rw [field]
  exact SEAElkiesMonomialWork.result_canonical config.csharp config.p positive _ _ _ _ _ _ _

theorem term_field (config : Config) (cell : Cell) (positive : 0 < config.p) :
    ((term config cell).value : ZMod config.p)=termMeaning config cell :=
  SEAElkiesMonomialWork.result_field config.reduced config.csharp config.p positive _ _ _ _ _ _ _

structure Report where
  value : Int
  work : Nat
  terms : Nat

def run (config : Config) : List Cell → Int → Report
  | [],incoming => ⟨incoming,0,0⟩
  | cell::rest,incoming =>
      if Selected config cell then
        let monomial := term config cell
        let next := add config.reduced config.csharp config.p incoming monomial.value
        let later := run config rest next.value
        ⟨later.value,monomial.work+next.work+later.work,later.terms+1⟩
      else run config rest incoming

def activeCount (config : Config) : List Cell → Nat
  | [] => 0
  | cell::rest => if Selected config cell then activeCount config rest+1 else activeCount config rest

def total (config : Config) : List Cell → ZMod config.p
  | [] => 0
  | cell::rest => if Selected config cell then termMeaning config cell+total config rest else total config rest

theorem terms_exact (config : Config) (cells : List Cell) (incoming : Int) :
    (run config cells incoming).terms=activeCount config cells := by
  induction cells generalizing incoming with
  | nil => rfl
  | cons cell rest ih =>
      by_cases selected : Selected config cell
      · simp only [run,activeCount,ite_eq_left selected,ih]
      · simp only [run,activeCount,ite_eq_right selected,ih]

theorem active_count_bound (config : Config) (cells : List Cell) : activeCount config cells ≤ cells.length := by
  induction cells with
  | nil => exact le_refl _
  | cons cell rest ih =>
      simp only [activeCount,List.length_cons]
      split <;> omega

theorem value_field (config : Config) (cells : List Cell) (positive : 0 < config.p) (incoming : Int) :
    ((run config cells incoming).value : ZMod config.p)=(incoming : ZMod config.p)+total config cells := by
  induction cells generalizing incoming with
  | nil => simp only [run,total,add_zero]
  | cons cell rest ih =>
      by_cases selected : Selected config cell
      · rw [run,ite_eq_left selected]
        change ((run config rest (add config.reduced config.csharp config.p incoming (term config cell).value).value).value : ZMod config.p)=_
        rw [ih,add_field config.reduced config.csharp config.p positive,term_field config cell positive,
          total,ite_eq_left selected]
        ring
      · simpa only [run,total,ite_eq_right selected] using ih incoming

theorem run_bounds (config : Config) (bounds : Bounds) (cells : List Cell) (totalBits : Nat)
    (positive : 0 < config.p) (inputs : InputsBounded config bounds)
    (fieldFits : config.p.size ≤ totalBits) (termFits : termBits config bounds ≤ totalBits)
    (incoming : Int) (bounded : Bounded cells bounds)
    (state : State config.reduced config.p (termBits config bounds) cells.length totalBits incoming) :
    State config.reduced config.p (termBits config bounds) 0 totalBits (run config cells incoming).value ∧
      (run config cells incoming).work ≤ activeCount config cells*(termBudget config bounds+addBudget config.reduced config.p totalBits) := by
  induction cells generalizing incoming with
  | nil => exact ⟨state,by simp only [run,activeCount,Nat.zero_mul,le_refl]⟩
  | cons cell rest ih =>
      have head := bounded cell List.mem_cons_self
      have tail : Bounded rest bounds := fun c member => bounded c (List.mem_cons_of_mem cell member)
      by_cases selected : Selected config cell
      · let monomial := term config cell
        let next := add config.reduced config.csharp config.p incoming monomial.value
        have termBound := term_bits config bounds cell positive head selected
        have monomialCost := term_cost config bounds cell positive inputs head selected
        have nextState := add_preserves_state config.reduced config.csharp config.p (termBits config bounds)
          rest.length totalBits positive incoming monomial.value state termBound
        have nextCost := add_complete_cost config.reduced config.csharp config.p (termBits config bounds)
          (rest.length+1) totalBits positive incoming monomial.value termFits fieldFits state termBound
          (fun field => term_canonical config cell positive field)
        change monomial.work ≤ termBudget config bounds at monomialCost
        change next.work ≤ addBudget config.reduced config.p totalBits at nextCost
        have later := ih next.value tail nextState
        rw [run,ite_eq_left selected]
        refine ⟨later.1,?_⟩
        change monomial.work+next.work+(run config rest next.value).work ≤ _
        rw [activeCount,ite_eq_left selected,Nat.add_mul,Nat.one_mul]
        omega
      · have earlier := state_mono_remaining config.reduced config.p (termBits config bounds)
          (rest.length+1) rest.length totalBits incoming (Nat.le_succ _) state
        simpa only [run,activeCount,ite_eq_right selected] using ih incoming tail earlier

theorem original_input_cost (config : Config) (bounds : Bounds) (cells : List Cell) (capacity : Nat)
    (positive : 0 < config.p) (inputs : InputsBounded config bounds)
    (bounded : Bounded cells bounds) (within : cells.length ≤ capacity) :
    (run config cells 0).value.natAbs.size ≤ sumBits (termBits config bounds) capacity ∧
      (run config cells 0).work ≤ activeCount config cells*
        (termBudget config bounds+addBudget config.reduced config.p (sumBits (termBits config bounds) capacity)) := by
  have termFits := sum_bits_cover_terms (termBits config bounds) capacity
  have fieldFits : config.p.size ≤ sumBits (termBits config bounds) capacity :=
    sum_bits_cover_field config.p _ capacity (by unfold termBits; omega)
  have initial := initial_state config.reduced config.p (termBits config bounds) capacity cells.length positive within
  have result := run_bounds config bounds cells _ positive inputs fieldFits termFits 0 bounded initial
  exact ⟨state_bits config.reduced config.p (termBits config bounds) 0 _ _ fieldFits result.1,result.2⟩

theorem filtered_stream (config : Config) (cells : List Cell) (incoming : Int) :
    run config (cells.filter (fun cell => decide (Selected config cell))) incoming = run config cells incoming := by
  induction cells generalizing incoming with
  | nil => rfl
  | cons cell rest ih =>
      by_cases selected : Selected config cell
      · simp only [List.filter_cons,decide_eq_true selected,ite_true,run,ite_eq_left selected,ih]
      · simp only [List.filter_cons,decide_eq_false selected,Bool.false_eq_true,ite_false,run,ite_eq_right selected,ih]

theorem field_canonical (config : Config) (cells : List Cell) (positive : 0 < config.p)
    (field : config.reduced=true) (incoming : Int) (initial : 0 ≤ incoming ∧ incoming < config.p) :
    0 ≤ (run config cells incoming).value ∧ (run config cells incoming).value < config.p := by
  induction cells generalizing incoming with
  | nil => exact initial
  | cons cell rest ih =>
      by_cases selected : Selected config cell
      · rw [run,ite_eq_left selected]
        apply ih
        rw [field]
        exact field_add_canonical config.csharp config.p positive _ _
      · simpa only [run,ite_eq_right selected] using ih incoming initial

theorem unselected_exact (config : Config) (cells : List Cell) (incoming : Int)
    (omitted : ∀ cell∈cells,¬Selected config cell) : run config cells incoming=⟨incoming,0,0⟩ := by
  induction cells with
  | nil => rfl
  | cons cell rest ih =>
      rw [run,ite_eq_right (omitted cell List.mem_cons_self)]
      exact ih (fun c member => omitted c (List.mem_cons_of_mem cell member))

end Cryptopals.SEAElkiesPartialStream
