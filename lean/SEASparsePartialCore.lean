import SEAStateResult
import SEAElkiesPartialControl

set_option autoImplicit false

/-! Stateful sparse monomials in the literal generic evaluator order.
The unreduced falling products precede both powers; the coefficient is
embedded only after the first product. All operation budgets are fixed
by the original coefficient-height and exponent-size caps. -/
namespace Cryptopals.SEASparsePartialCore

open SEAStateResult SEAElkiesPartialStream SchoofCrtStepWork

structure Arithmetic (T S : Type) where
  constant : Int → Action T S
  add : T → T → Action T S
  mul : T → T → Action T S
  power : T → Nat → Action T S

structure Prices where
  constant : Nat
  add : Nat
  mul : Nat
  power : Nat

structure Safe {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (constantBits exponentBits : Nat) (prices : Prices) : Prop where
  constant : ∀ n, n.natAbs.size ≤ constantBits →
    Bounded valid invariant prices.constant (ops.constant n) ∧ Total invariant (ops.constant n)
  add : ∀ a b, valid a → valid b →
    Bounded valid invariant prices.add (ops.add a b) ∧ Total invariant (ops.add a b)
  mul : ∀ a b, valid a → valid b →
    Bounded valid invariant prices.mul (ops.mul a b) ∧ Total invariant (ops.mul a b)
  power : ∀ a n, valid a → n.size ≤ exponentBits →
    Bounded valid invariant prices.power (ops.power a n) ∧ Total invariant (ops.power a n)

def pad {T S : Type} (extra : Nat) (action : Action T S) : Action T S := fun state =>
  let result := action state
  ⟨result.value,result.state,result.cost+extra⟩

theorem pad_bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (action : Action T S) (budget extra : Nat) (safe : Bounded valid invariant budget action) :
    Bounded valid invariant (budget+extra) (pad extra action) :=
  ⟨fun state hs => Nat.add_le_add_right (safe.1 state hs) extra,safe.2⟩

theorem pad_total {T S : Type} (invariant : S → Prop) (action : Action T S) (extra : Nat)
    (total : Total invariant action) : Total invariant (pad extra action) := total

def selector (dx dy : Nat) : Config := ⟨true,false,0,0,0,dx,dy⟩

def weighted {T S : Type} (ops : Arithmetic T S) (x y : T) (nx ny : Nat) (scalar : Int) : Action T S :=
    bind (ops.power x nx) fun px =>
      bind (ops.power y ny) fun py =>
        bind (ops.mul px py) fun product =>
          bind (ops.constant scalar) fun coefficient =>
            bind (ops.mul coefficient product) fun weighted => pure weighted

def term {T S : Type} (ops : Arithmetic T S) (x y : T) (dx dy : Nat) (cell : Cell) : Action T S :=
  let scaled := SEAElkiesMonomialScale.compute cell.coefficient cell.i cell.j dx dy
  pad (scaled.work+charge cell.i dx+charge cell.j dy+6)
    (weighted ops x y (cell.i-dx) (cell.j-dy) scaled.value)

def termBudget (prices : Prices) (coefficientBits rows columns dx dy : Nat) : Nat :=
  2*prices.power+2*prices.mul+prices.constant+5+
    SEAElkiesMonomialScale.budget coefficientBits rows columns dx dy+
    (2*rows.size+1)^2+(2*columns.size+1)^2+6

def coefficientHeight (coefficientBits rows columns dx dy : Nat) : Nat :=
  SEAElkiesMonomialScale.height coefficientBits rows columns dx dy

def exponentBits (rows columns : Nat) : Nat := max rows.size columns.size

theorem selected_caps (cell : Cell) (rows columns coefficientBits dx dy : Nat)
    (bounded : cell.i ≤ rows ∧ cell.j ≤ columns ∧ cell.coefficient.natAbs.size ≤ coefficientBits)
    (selected : Selected (selector dx dy) cell) :
    (SEAElkiesMonomialScale.compute cell.coefficient cell.i cell.j dx dy).value.natAbs.size ≤
      coefficientHeight coefficientBits rows columns dx dy ∧
    (cell.i-dx).size ≤ exponentBits rows columns ∧ (cell.j-dy).size ≤ exponentBits rows columns := by
  have scaled := SEAElkiesMonomialScale.value_bits cell.coefficient cell.i cell.j dx dy rows columns
    coefficientBits bounded.1 bounded.2.1 (selected.1.trans bounded.1) (selected.2.1.trans bounded.2.1) bounded.2.2
  exact ⟨scaled,(Nat.size_le_size ((Nat.sub_le _ _).trans bounded.1)).trans (le_max_left _ _),
    (Nat.size_le_size ((Nat.sub_le _ _).trans bounded.2.1)).trans (le_max_right _ _)⟩

theorem term_bounded {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (rows columns coefficientBits dx dy : Nat)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits rows columns dx dy) (exponentBits rows columns) prices)
    (x y : T) (hx : valid x) (hy : valid y) (cell : Cell)
    (bounded : cell.i ≤ rows ∧ cell.j ≤ columns ∧ cell.coefficient.natAbs.size ≤ coefficientBits)
    (selected : Selected (selector dx dy) cell) :
    Bounded valid invariant (termBudget prices coefficientBits rows columns dx dy) (term ops x y dx dy cell) := by
  have caps := selected_caps cell rows columns coefficientBits dx dy bounded selected
  let scaled := SEAElkiesMonomialScale.compute cell.coefficient cell.i cell.j dx dy
  have body := bind_bounded valid valid invariant _ _ (ops.power x (cell.i-dx)) _ (safe.power _ _ hx caps.2.1).1
    (fun px hp => bind_bounded valid valid invariant _ _ (ops.power y (cell.j-dy)) _ (safe.power _ _ hy caps.2.2).1
      (fun py hq => bind_bounded valid valid invariant _ _ (ops.mul px py) _ (safe.mul _ _ hp hq).1
        (fun product ht => bind_bounded valid valid invariant _ _ (ops.constant scaled.value) _ (safe.constant _ caps.1).1
          (fun coefficient hc => bind_bounded valid valid invariant _ _ (ops.mul coefficient product) _ (safe.mul _ _ hc ht).1
            (fun weighted hw => pure_bounded valid invariant weighted hw)))))
  have scaleCost := SEAElkiesMonomialScale.complete_cost cell.coefficient cell.i cell.j dx dy rows columns
    coefficientBits bounded.1 bounded.2.1 (selected.1.trans bounded.1) (selected.2.1.trans bounded.2.1) bounded.2.2
  have ix := charge_bound (cell.i : Int) dx rows.size (by simpa using Nat.size_le_size bounded.1)
    (by simpa only [selector,Int.natAbs_natCast] using Nat.size_le_size (selected.1.trans bounded.1))
  have iy := charge_bound (cell.j : Int) dy columns.size (by simpa using Nat.size_le_size bounded.2.1)
    (by simpa only [selector,Int.natAbs_natCast] using Nat.size_le_size (selected.2.1.trans bounded.2.1))
  have padded := pad_bounded valid invariant _ _ (scaled.work+charge cell.i dx+charge cell.j dy+6) body
  apply bounded_mono _ _ _ _ _ padded
  change scaled.work ≤ _ at scaleCost
  unfold termBudget
  omega

theorem term_total {T S : Type} (ops : Arithmetic T S) (valid : T → Prop)
    (invariant : S → Prop) (prices : Prices) (rows columns coefficientBits dx dy : Nat)
    (safe : Safe ops valid invariant (coefficientHeight coefficientBits rows columns dx dy) (exponentBits rows columns) prices)
    (x y : T) (hx : valid x) (hy : valid y) (cell : Cell)
    (bounded : cell.i ≤ rows ∧ cell.j ≤ columns ∧ cell.coefficient.natAbs.size ≤ coefficientBits)
    (selected : Selected (selector dx dy) cell) : Total invariant (term ops x y dx dy cell) := by
  have caps := selected_caps cell rows columns coefficientBits dx dy bounded selected
  let scaled := SEAElkiesMonomialScale.compute cell.coefficient cell.i cell.j dx dy
  apply pad_total
  exact bind_total valid invariant _ _ (safe.power _ _ hx caps.2.1).1.2 (safe.power _ _ hx caps.2.1).2
    (fun px hp => bind_total valid invariant _ _ (safe.power _ _ hy caps.2.2).1.2 (safe.power _ _ hy caps.2.2).2
      (fun py hq => bind_total valid invariant _ _ (safe.mul _ _ hp hq).1.2 (safe.mul _ _ hp hq).2
        (fun product ht => bind_total valid invariant _ _ (safe.constant scaled.value caps.1).1.2 (safe.constant _ caps.1).2
          (fun coefficient hc => bind_total valid invariant _ _ (safe.mul _ _ hc ht).1.2 (safe.mul _ _ hc ht).2
            (fun weighted hw => pure_total invariant weighted)))))

end Cryptopals.SEASparsePartialCore
