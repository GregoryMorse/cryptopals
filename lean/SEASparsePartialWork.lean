import SEASparsePartialCore

set_option autoImplicit false

/-! Complete stateful sparse partials. Selected terms are immediately
accumulated into the preceding result. Omitted cells preserve the cache;
actual host loop guards are paid separately, including excessive orders. -/
namespace Cryptopals.SEASparsePartialWork

open SEAStateResult SEASparsePartialCore SEAElkiesPartialStream SEAElkiesPartialLayout

def run {T S : Type} (ops : Arithmetic T S) (x y : T) (dx dy : Nat) : List Cell → T → Action T S
  | [],incoming => pure incoming
  | cell::rest,incoming =>
      if Selected (selector dx dy) cell then
        bind (term ops x y dx dy cell) fun monomial =>
          bind (ops.add incoming monomial) fun next => run ops x y dx dy rest next
      else run ops x y dx dy rest incoming

def active (dx dy : Nat) (cells : List Cell) : Nat := activeCount (selector dx dy) cells

def perTerm (prices : Prices) (coefficientBits rows columns dx dy : Nat) : Nat :=
  termBudget prices coefficientBits rows columns dx dy+prices.add+2

theorem run_bounded {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (rows columns coefficientBits dx dy : Nat)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits rows columns dx dy) (exponentBits rows columns) prices)
    (x y : T) (hx : valid x) (hy : valid y) (cells : List Cell)
    (bounded : SEAElkiesPartialStream.Bounded cells ⟨rows,columns,coefficientBits,0,0⟩)
    (incoming : T) (good : valid incoming) :
    SEAStateResult.Bounded valid invariant
      (active dx dy cells*perTerm prices coefficientBits rows columns dx dy) (run ops x y dx dy cells incoming) := by
  induction cells generalizing incoming with
  | nil => simpa only [run,active,activeCount,Nat.zero_mul] using pure_bounded valid invariant incoming good
  | cons cell rest ih =>
      have head := bounded cell List.mem_cons_self
      have tail : SEAElkiesPartialStream.Bounded rest ⟨rows,columns,coefficientBits,0,0⟩ :=
        fun c member => bounded c (List.mem_cons_of_mem cell member)
      by_cases selected : Selected (selector dx dy) cell
      · rw [run,ite_eq_left selected]
        have body := bind_bounded valid valid invariant _ _ (term ops x y dx dy cell) _
          (term_bounded ops valid invariant prices rows columns coefficientBits dx dy safe x y hx hy cell head selected)
          (fun monomial hm => bind_bounded valid valid invariant _ _ (ops.add incoming monomial) _
            (safe.add _ _ good hm).1 (fun next hn => ih tail next hn))
        apply bounded_mono _ _ _ _ _ body
        simp only [active,activeCount,ite_eq_left selected,Nat.add_mul,Nat.one_mul,perTerm]
        omega
      · simpa only [run,active,activeCount,ite_eq_right selected] using ih tail incoming good

theorem run_total {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (rows columns coefficientBits dx dy : Nat)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits rows columns dx dy) (exponentBits rows columns) prices)
    (x y : T) (hx : valid x) (hy : valid y) (cells : List Cell)
    (bounded : SEAElkiesPartialStream.Bounded cells ⟨rows,columns,coefficientBits,0,0⟩)
    (incoming : T) (good : valid incoming) : Total invariant (run ops x y dx dy cells incoming) := by
  induction cells generalizing incoming with
  | nil => exact pure_total invariant incoming
  | cons cell rest ih =>
      have head := bounded cell List.mem_cons_self
      have tail : SEAElkiesPartialStream.Bounded rest ⟨rows,columns,coefficientBits,0,0⟩ :=
        fun c member => bounded c (List.mem_cons_of_mem cell member)
      by_cases selected : Selected (selector dx dy) cell
      · rw [run,ite_eq_left selected]
        exact bind_total valid invariant _ _
          (term_bounded ops valid invariant prices rows columns coefficientBits dx dy safe x y hx hy cell head selected).2
          (term_total ops valid invariant prices rows columns coefficientBits dx dy safe x y hx hy cell head selected)
          (fun monomial hm => bind_total valid invariant _ _ (safe.add _ _ good hm).1.2 (safe.add _ _ good hm).2
            (fun next hn => ih tail next hn))
      · simpa only [run,ite_eq_right selected] using ih tail incoming good

def compute {T S : Type} (ops : Arithmetic T S) (csharp : Bool) (x y : T) (dx dy : Nat)
    (input : List (List Int)) : Action T S :=
  pad (SEAElkiesPartialControl.compute csharp dx dy input)
    (bind (ops.constant 0) fun initial => run ops x y dx dy (cells 0 input) initial)

def budget (prices : Prices) (coefficientBits rows columns dx dy : Nat) : Nat :=
  prices.constant+rows*columns*perTerm prices coefficientBits rows columns dx dy+1+
    SEAElkiesPartialControl.budget rows columns dx dy coefficientBits

theorem compute_bounded {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (columns coefficientBits dx dy : Nat)
    (input : List (List Int)) (bounded : InputBounded input columns coefficientBits)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits input.length columns dx dy)
      (exponentBits input.length columns) prices)
    (csharp : Bool) (x y : T) (hx : valid x) (hy : valid y) :
    SEAStateResult.Bounded valid invariant (budget prices coefficientBits input.length columns dx dy)
      (compute ops csharp x y dx dy input) := by
  have layout := original_bounds input columns coefficientBits 0 0 bounded
  have body := bind_bounded valid valid invariant _ _ (ops.constant 0) _ (safe.constant 0 (by simp)).1
    (fun initial hi => run_bounded ops valid invariant prices input.length columns coefficientBits dx dy
      safe x y hx hy (cells 0 input) layout initial hi)
  have padded := pad_bounded valid invariant _ _ (SEAElkiesPartialControl.compute csharp dx dy input) body
  have count := SEAElkiesPartialLayout.active_count_bound (selector dx dy) input columns coefficientBits bounded
  have capacity := Nat.mul_le_mul_right (perTerm prices coefficientBits input.length columns dx dy) count
  have control := SEAElkiesPartialControl.complete_cost csharp dx dy columns coefficientBits input bounded
  apply bounded_mono _ _ _ _ _ padded
  unfold budget active at *
  omega

theorem compute_total {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (columns coefficientBits dx dy : Nat)
    (input : List (List Int)) (bounded : InputBounded input columns coefficientBits)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits input.length columns dx dy)
      (exponentBits input.length columns) prices)
    (csharp : Bool) (x y : T) (hx : valid x) (hy : valid y) :
    Total invariant (compute ops csharp x y dx dy input) := by
  apply pad_total
  exact bind_total valid invariant _ _ (safe.constant 0 (by simp)).1.2 (safe.constant 0 (by simp)).2
    (fun initial hi => run_total ops valid invariant prices input.length columns coefficientBits dx dy
      safe x y hx hy _ (original_bounds input columns coefficientBits 0 0 bounded) initial hi)

theorem unselected_run {T S : Type} (ops : Arithmetic T S) (x y incoming : T) (dx dy : Nat)
    (cells : List Cell) (omitted : ∀ cell∈cells, ¬Selected (selector dx dy) cell) :
    run ops x y dx dy cells incoming=pure incoming := by
  induction cells with
  | nil => rfl
  | cons cell rest ih =>
      rw [run,ite_eq_right (omitted cell List.mem_cons_self)]
      exact ih (fun c member => omitted c (List.mem_cons_of_mem cell member))

theorem filtered_run {T S : Type} (ops : Arithmetic T S) (x y incoming : T) (dx dy : Nat)
    (cells : List Cell) :
    run ops x y dx dy (cells.filter (fun cell => decide (Selected (selector dx dy) cell))) incoming=
      run ops x y dx dy cells incoming := by
  induction cells generalizing incoming with
  | nil => rfl
  | cons cell rest ih =>
      by_cases selected : Selected (selector dx dy) cell
      · simp only [List.filter_cons,decide_eq_true selected,ite_true,run,ite_eq_left selected,ih]
      · simp only [List.filter_cons,decide_eq_false selected,Bool.false_eq_true,ite_false,run,ite_eq_right selected,ih]

end Cryptopals.SEASparsePartialWork
