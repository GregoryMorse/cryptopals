import SEAProgramDomain
import SEAGenericTargetProgram
import SEAQuotientPartialWork

set_option autoImplicit false

/-! Complete generic target over the whole eta-fiber quotient. Canonical
representatives and a retained reciprocal cache are intrinsic carriers.
All operation and partial bounds are derived from original inputs, including
nonunit rejection. No successful target transcript is a premise. -/
namespace Cryptopals.SEAQuotientTargetWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofModularProductWork SEAStateResult SEAProgramWork

abbrev Valid := SEAQuotientArithmeticWork.ValueSafe
abbrev Invariant := SEAQuotientArithmeticWork.CacheSafe

def empty (p degree : Nat) : {value : List Int // Valid p degree value} := ⟨[],rfl,Nat.zero_le _⟩

noncomputable def base (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length)
    (operation : SEAQuotientArithmeticWork.Operation)
    (left right : {value : List Int // Valid p initial.length value}) : Action (List Int) Cache :=
  SEAQuotientArithmeticWork.execute csharp p initial canonical positive operation left.val right.val right.property.1

theorem base_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (operation : SEAQuotientArithmeticWork.Operation)
    (left right : {value : List Int // Valid p initial.length value}) :
    Bounded (Valid p initial.length) (Invariant p initial)
      (SEAQuotientArithmeticWork.budget csharp height initial.length operation)
      (base csharp p initial canonical positive operation left right) := by
  constructor
  · intro state good
    exact (SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      operation left.val right.val left.property right.property state good).2.2
  · intro state good
    have body := SEAQuotientArithmeticWork.whole_operation_closed csharp p height within initial canonical positive
      operation left.val right.val left.property right.property state good
    exact ⟨body.2.1,body.1⟩

noncomputable def raw (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (canonical : Canonical p initial) (positive : 0 < initial.length) (input : List (List Int)) :
    SEAProgramDomain.Arithmetic (List Int) Cache (Valid p initial.length) where
  constant := fun n => base csharp p initial canonical positive (.constant n) (empty p _) (empty p _)
  unary := fun operation value => match operation with
    | .neg => base csharp p initial canonical positive .neg value (empty p _)
    | .power n => base csharp p initial canonical positive (.power n) value (empty p _)
    | .inverse | .guard => fun state => ⟨none,state,0⟩
  binary := fun operation left right => match operation with
    | .add => base csharp p initial canonical positive .add left right
    | .sub => base csharp p initial canonical positive .sub left right
    | .mul => base csharp p initial canonical positive .mul left right
    | .div => base csharp p initial canonical positive .div left right
    | .partialDerivative dx dy => SEAQuotientPartialWork.compute csharp p initial left.val right.val dx dy input

def prices (csharp : Bool) (height degree bits rows columns : Nat) : Prices where
  constant := fun n => SEAQuotientArithmeticWork.budget csharp height degree (.constant n)
  unary := fun operation => match operation with
    | .neg => SEAQuotientArithmeticWork.budget csharp height degree .neg
    | .power n => SEAQuotientArithmeticWork.budget csharp height degree (.power n)
    | .inverse | .guard => 0
  binary := fun operation => match operation with
    | .add => SEAQuotientArithmeticWork.budget csharp height degree .add
    | .sub => SEAQuotientArithmeticWork.budget csharp height degree .sub
    | .mul => SEAQuotientArithmeticWork.budget csharp height degree .mul
    | .div => SEAQuotientArithmeticWork.budget csharp height degree .div
    | .partialDerivative dx dy => SEAQuotientPartialWork.budget csharp height degree bits rows columns dx dy

theorem raw_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAProgramDomain.Safe (Invariant p initial) (raw csharp p initial canonical positive input)
      (prices csharp height initial.length bits input.length columns) where
  constant := fun n => base_bounded csharp p height within initial canonical positive (.constant n) (empty p _) (empty p _)
  unary := by
    intro operation value
    cases operation with
    | neg => exact base_bounded csharp p height within initial canonical positive .neg value (empty p _)
    | power n => exact base_bounded csharp p height within initial canonical positive (.power n) value (empty p _)
    | inverse | guard => exact ⟨fun _ _ => Nat.le_refl _,fun _ good => ⟨good,fun _ found => by cases found⟩⟩
  binary := by
    intro operation left right
    cases operation with
    | add => exact base_bounded csharp p height within initial canonical positive .add left right
    | sub => exact base_bounded csharp p height within initial canonical positive .sub left right
    | mul => exact base_bounded csharp p height within initial canonical positive .mul left right
    | div => exact base_bounded csharp p height within initial canonical positive .div left right
    | partialDerivative dx dy =>
        exact SEAQuotientPartialWork.complete_bounded csharp p height within initial canonical positive
          left.val right.val left.property right.property dx dy columns bits input bounded

noncomputable def arithmetic (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :=
  SEAProgramDomain.constrained (Valid p initial.length) (Invariant p initial)
    (raw csharp p initial canonical positive input) (prices csharp height initial.length bits input.length columns)
    (raw_bounded csharp p height within initial canonical positive bits columns input bounded)

theorem complete_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : {value : List Int // Valid p initial.length value}) :
    Bounded (fun _ => True) (fun _ => True)
      (SEAGenericTargetProgram.budget (prices csharp height initial.length bits input.length columns) ell s)
      (SEAGenericTargetProgram.compute (arithmetic csharp p height within initial canonical positive bits columns input bounded) ell s a b g) :=
  SEAGenericTargetProgram.complete_bounded _ _ (SEAProgramDomain.sealed_bounded _ _ _ _
    (raw_bounded csharp p height within initial canonical positive bits columns input bounded)) ell s a b g

theorem from_original_input (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : {value : List Int // Valid p initial.length value}) :
    let setup := SEAQuotientConstructionWork.execute csharp p initial
    let state : {state : Cache // Invariant p initial state} := ⟨setup.cache,SEAQuotientArithmeticWork.initialized_cache csharp p initial positive⟩
    let result := SEAGenericTargetProgram.compute (arithmetic csharp p height within initial canonical positive bits columns input bounded) ell s a b g state
    setup.cost+result.cost ≤ SEAQuotientConstructionWork.budget height initial.length+
      SEAGenericTargetProgram.budget (prices csharp height initial.length bits input.length columns) ell s := by
  exact Nat.add_le_add (SEAQuotientConstructionWork.complete_cost csharp p height within initial canonical)
    ((complete_bounded csharp p height within initial canonical positive bits columns input bounded ell s a b g).1 _ True.intro)

end Cryptopals.SEAQuotientTargetWork
