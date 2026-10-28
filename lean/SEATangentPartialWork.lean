import SEATangentPartialInstance
import SEAElkiesPartialInputs

set_option autoImplicit false

/-! The whole regular-route sparse partial over literal scalar tangent
pairs. Dual-number semantics covers both the value and its derivative;
canonical components give exact host agreement. -/
namespace Cryptopals.SEATangentPartialWork

open SEATangentPartialInstance
open scoped RightActions

def compute (csharp : Bool) (p : Nat) (x y : Int×Int) (dx dy : Nat) (input : List (List Int)) :
    SEAStateResult.Action (Int×Int) Unit :=
  SEASparsePartialWork.compute (arithmetic csharp p) csharp x y dx dy input

def budget (p bits rows columns dx dy : Nat) : Nat :=
  SEASparsePartialWork.budget (prices p (SEASparsePartialCore.coefficientHeight bits rows columns dx dy)
    (SEASparsePartialCore.exponentBits rows columns)) bits rows columns dx dy

theorem complete_bounded (csharp : Bool) (p : Nat) (positive : 0 < p)
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Bounded (Valid p) Invariant (budget p bits input.length columns dx dy)
      (compute csharp p x y dx dy input) :=
  SEASparsePartialWork.compute_bounded _ _ _ _ columns bits dx dy input bounded
    (safe csharp p _ _ positive) csharp x y hx hy

theorem always_returns (csharp : Bool) (p : Nat) (positive : 0 < p)
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Total Invariant (compute csharp p x y dx dy input) :=
  SEASparsePartialWork.compute_total _ _ _ _ columns bits dx dy input bounded
    (safe csharp p _ _ positive) csharp x y hx hy

theorem complete_derivative (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Ensures (fun answer => Valid p answer ∧ decode p answer=
      SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input)))
        (decode p x) (decode p y)) Invariant (compute csharp p x y dx dy input) :=
  SEASparsePartialSemantics.complete_derivative _ _ _ _ columns bits dx dy input bounded
    (meaning csharp p _ _) csharp x y hx hy

theorem canonical_decode_injective (p : Nat) (first second : Int×Int)
    (hf : Valid p first) (hs : Valid p second) (equal : decode p first=decode p second) : first=second := by
  apply Prod.ext
  · exact SEAElkiesPartialWork.canonical_int_eq p first.1 second.1 hf.1 hs.1 (congrArg TrivSqZeroExt.fst equal)
  · exact SEAElkiesPartialWork.canonical_int_eq p first.2 second.2 hf.2 hs.2 (congrArg TrivSqZeroExt.snd equal)

theorem host_results_agree (p : Nat) [Fact (Nat.Prime p)]
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (first second : Int×Int)
    (returnedLeft : (compute false p x y dx dy input ()).value=some first)
    (returnedRight : (compute true p x y dx dy input ()).value=some second) : first=second := by
  have left := (complete_derivative false p x y hx hy dx dy columns bits input bounded () True.intro).2 first returnedLeft
  have right := (complete_derivative true p x y hx hy dx dy columns bits input bounded () True.intro).2 second returnedRight
  exact canonical_decode_injective p first second left.1 right.1 (left.2.trans right.2.symm)

def firstHom (p : Nat) : DualNumber (ZMod p) →+* ZMod p where
  toFun := TrivSqZeroExt.fst
  map_one' := rfl
  map_mul' := fun _ _ => rfl
  map_zero' := rfl
  map_add' := fun _ _ => rfl

theorem value_derivative (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Ensures (fun answer => Valid p answer ∧ (answer.1 : ZMod p)=
      SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input)))
        (x.1 : ZMod p) (y.1 : ZMod p)) Invariant (compute csharp p x y dx dy input) :=
  SEASparsePartialSemantics.complete_derivative _ _ _ _ columns bits dx dy input bounded
    (SEASparsePartialSemantics.map_meaning _ _ _ _ _ _ (meaning csharp p _ _) (firstHom p)) csharp x y hx hy

theorem host_options_agree (p : Nat) [Fact (Nat.Prime p)]
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    (compute false p x y dx dy input ()).value=(compute true p x y dx dy input ()).value := by
  obtain ⟨first,hf⟩ := always_returns false p (Fact.out : Nat.Prime p).pos x y hx hy dx dy columns bits input bounded () True.intro
  obtain ⟨second,hs⟩ := always_returns true p (Fact.out : Nat.Prime p).pos x y hx hy dx dy columns bits input bounded () True.intro
  rw [hf,hs]
  exact congrArg some (host_results_agree p x y hx hy dx dy columns bits input bounded first second hf hs)

theorem scalar_value_agrees (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (x y : Int×Int) (hx : Valid p x) (hy : Valid p y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (answer : Int×Int) (returned : (compute csharp p x y dx dy input ()).value=some answer) :
    answer.1=(SEAElkiesPartialWork.compute true csharp p x.1 y.1 dx dy input).value := by
  have value := (value_derivative csharp p x y hx hy dx dy columns bits input bounded () True.intro).2 answer returned
  apply SEAElkiesPartialWork.canonical_int_eq p _ _ value.1.1
    (SEAElkiesPartialWork.result_canonical true csharp p (Fact.out : Nat.Prime p).pos _ _ _ _ _)
  exact value.2.trans (SEAElkiesPartialWork.result_derivative true csharp p (Fact.out : Nat.Prime p).pos _ _ _ _ _).symm

end Cryptopals.SEATangentPartialWork
