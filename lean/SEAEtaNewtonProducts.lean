import SEAEtaNewtonWrite

set_option autoImplicit false

/-! Complete source-order accumulation of prepared Newton products.
Multiplication is a separate caller component, not an assumed fee. Each
row is consumed before the next; all actual shifted writes retain their
order. Uniform bounds derive every row/cell prefix from input products. -/
namespace Cryptopals.SEAEtaNewtonProducts

open SEASeriesReductionWork

structure Product where
  values : List Int
  shift : Nat

def column (products : List Product) (n : Nat) : List Int :=
  products.map (fun product => SEAEtaNewtonWrite.rowValue product.values product.shift n)

def mass (products : List Product) (n : Nat) : Nat := SEAEtaNewtonSum.mass (column products n)

def cells (products : List Product) : Nat := (products.map (fun product => product.values.length)).sum

def InputsBounded (products : List Product) (precision bits : Nat) : Prop :=
  ∀ product∈products,product.shift+product.values.length ≤ precision ∧ Bounded product.values bits

def run : List Product → (Nat→Int) → SEAEtaNewtonWrite.Report
  | [], incoming => ⟨incoming,1,0⟩
  | product::rest, incoming =>
      let written := SEAEtaNewtonWrite.run product.shift product.values.length product.values 0 incoming
      let later := run rest written.state
      ⟨later.state,written.work+8+later.work,written.writes+later.writes⟩

def budget (products : List Product) (precision bits : Nat) : Nat :=
  cells products*(SEAEtaNewtonSum.stepBudget bits+SEAEtaNewtonWrite.controlBudget precision)+
    products.length*(SEAEtaNewtonWrite.finalBudget precision+8)+1

def compute (products : List Product) (precision : Nat) : SEAEtaNewtonWrite.Report :=
  let made := run products (fun _ => 0)
  { made with work := made.work+2*precision+4 }

def entryBudget (products : List Product) (precision productBits stages : Nat) : Nat :=
  budget products precision (productBits+stages.size)+2*precision+4

theorem mass_cons (product : Product) (rest : List Product) (n : Nat) :
    mass (product::rest) n=(SEAEtaNewtonWrite.rowValue product.values product.shift n).natAbs+mass rest n := rfl

theorem column_bounds (products : List Product) (n bits : Nat)
    (bounded : ∀ product∈products,Bounded product.values bits) :
    Bounded (column products n) bits := by
  intro value member
  obtain ⟨product,inside,rfl⟩ := List.mem_map.mp member
  exact SEAEtaNewtonWrite.row_value_bounds product.values product.shift n bits (bounded product inside)

theorem uniform_envelope (products : List Product) (n bits stages : Nat)
    (fits : products.length ≤ stages) (bounded : ∀ product∈products,Bounded product.values bits) :
    mass products n < 2^(bits+stages.size) := by
  exact SEAEtaNewtonSum.uniform_envelope (column products n) bits stages
    (by simpa only [column,List.length_map] using fits) (column_bounds products n bits bounded)

theorem source_state (products : List Product) (incoming : Nat→Int) (n : Nat) :
    (run products incoming).state n=incoming n+(column products n).sum := by
  induction products generalizing incoming with
  | nil => simp [run,column]
  | cons product rest ih =>
      change (run rest (SEAEtaNewtonWrite.run product.shift product.values.length product.values 0 incoming).state).state n=_
      rw [ih,SEAEtaNewtonWrite.source_state]
      simp only [Nat.add_zero,column,List.map_cons,List.sum_cons,add_assoc]

theorem source_order_append (before after : List Product) (incoming : Nat→Int) (n : Nat) :
    (run (before++after) incoming).state n=(run after (run before incoming).state).state n := by
  simp only [source_state,column,List.map_append,List.sum_append,add_assoc]

theorem post_mass (products : List Product) (incoming : Nat→Int) (n : Nat) :
    ((run products incoming).state n).natAbs ≤ (incoming n).natAbs+mass products n := by
  rw [source_state]
  exact (Int.natAbs_add_le _ _).trans (Nat.add_le_add_left (SEAEtaNewtonSum.sum_mass _) _)

theorem writes_exact (products : List Product) (incoming : Nat→Int) :
    (run products incoming).writes=cells products := by
  induction products generalizing incoming with
  | nil => rfl
  | cons product rest ih =>
      simp only [run,SEAEtaNewtonWrite.writes_exact,ih,cells,List.map_cons,List.sum_cons]

theorem complete_run_cost (products : List Product) (precision bits : Nat) (incoming : Nat→Int)
    (inside : ∀ product∈products,product.shift+product.values.length ≤ precision)
    (envelope : ∀ n,(incoming n).natAbs+mass products n < 2^bits) :
    (run products incoming).work ≤ budget products precision bits := by
  induction products generalizing incoming with
  | nil => simp [run,budget,cells]
  | cons product rest ih =>
      let written := SEAEtaNewtonWrite.run product.shift product.values.length product.values 0 incoming
      have row := SEAEtaNewtonWrite.complete_cost product.values product.shift product.values.length 0 precision bits incoming
        (mass rest) (by omega) (inside product List.mem_cons_self)
        (by intro n; simpa only [Nat.add_zero,mass_cons,Nat.add_assoc] using envelope n)
      have advanced : ∀ n,(written.state n).natAbs+mass rest n < 2^bits := by
        intro n
        have bound := SEAEtaNewtonWrite.post_mass product.values product.shift product.values.length 0 incoming (mass rest) n
        simp only [Nat.add_zero] at bound
        exact bound.trans_lt (by simpa only [mass_cons,Nat.add_assoc] using envelope n)
      have later := ih written.state (fun next member => inside next (List.mem_cons_of_mem product member)) advanced
      change written.work+8+(run rest written.state).work ≤ _
      change written.work ≤ SEAEtaNewtonWrite.budget precision bits product.values.length at row
      simp only [budget,cells,List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul,
        SEAEtaNewtonWrite.budget] at *
      omega

theorem complete_cost (products : List Product) (precision productBits stages : Nat)
    (fits : products.length ≤ stages) (bounded : InputsBounded products precision productBits) :
    (compute products precision).work ≤ entryBudget products precision productBits stages := by
  have made := complete_run_cost products precision (productBits+stages.size) (fun _ => 0)
    (fun product member => (bounded product member).1)
    (by intro n; simpa only [Int.natAbs_zero,Nat.zero_add] using
      uniform_envelope products n productBits stages fits (fun product member => (bounded product member).2))
  dsimp only [compute,entryBudget]
  omega

theorem complete_prefix_bits (products : List Product) (precision productBits stages count n : Nat)
    (fits : products.length ≤ stages) (bounded : InputsBounded products precision productBits) :
    ((run (products.take count) (fun _ => 0)).state n).natAbs.size ≤ productBits+stages.size := by
  have bound := post_mass (products.take count) (fun _ => 0) n
  have clipped : (products.take count).length ≤ stages := by
    rw [List.length_take]
    exact (Nat.min_le_right count products.length).trans fits
  have envelope := uniform_envelope (products.take count) n productBits stages clipped
    (fun product member => (bounded product (List.mem_of_mem_take member)).2)
  simp only [Int.natAbs_zero,Nat.zero_add] at bound
  exact Nat.size_le.mpr (bound.trans_lt envelope)

theorem partial_row_bits (before : List Product) (current : Product) (precision productBits stages count n : Nat)
    (fits : before.length+1 ≤ stages)
    (bounded : InputsBounded (before++[current]) precision productBits) :
    ((SEAEtaNewtonWrite.run current.shift current.values.length (current.values.take count) 0
      (run before (fun _ => 0)).state).state n).natAbs.size ≤ productBits+stages.size := by
  let clippedProduct : Product := ⟨current.values.take count,current.shift⟩
  have domain : InputsBounded (before++[clippedProduct]) precision productBits := by
    intro product member
    rcases List.mem_append.mp member with prior | last
    · exact bounded product (List.mem_append_left _ prior)
    · have equal : product=clippedProduct := by simpa only [List.mem_singleton] using last
      subst product
      have full := bounded current (List.mem_append_right _ (List.mem_singleton_self _))
      refine ⟨?_,?_⟩
      · have clipped : (current.values.take count).length ≤ current.values.length := by
          rw [List.length_take]
          exact Nat.min_le_right count current.values.length
        dsimp only [clippedProduct]
        omega
      · intro value contains
        exact full.2 value (List.mem_of_mem_take contains)
  have result := complete_prefix_bits (before++[clippedProduct]) precision productBits stages
    (before++[clippedProduct]).length n (by simpa only [List.length_append,List.length_singleton] using fits) domain
  rw [List.take_length,source_order_append] at result
  change ((SEAEtaNewtonWrite.run current.shift (current.values.take count).length (current.values.take count) 0
    (run before (fun _ => 0)).state).state n).natAbs.size ≤ _ at result
  rw [SEAEtaNewtonWrite.source_state] at result ⊢
  exact result

end Cryptopals.SEAEtaNewtonProducts
