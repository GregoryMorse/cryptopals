import SEAQuotientPartialInstance
import SEAElkiesPartialInputs

set_option autoImplicit false

/-! Whole quotient partials, from original matrix/field/modulus inputs.
The formal derivative identity is in the entire quotient, and canonical
representatives turn it into exact cross-language array agreement. -/
namespace Cryptopals.SEAQuotientPartialWork

open Polynomial SchoofModularProductWork SchoofCanonicalCoefficients SEAQuotientPartialInstance
open SchoofIntBridge SchoofFixedCanonicalArrays

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (x y : List Int) (dx dy : Nat) (input : List (List Int)) : SEAStateResult.Action (List Int) Cache :=
  SEASparsePartialWork.compute (arithmetic csharp p initial) csharp x y dx dy input

def budget (csharp : Bool) (height degree coefficientBits rows columns dx dy : Nat) : Nat :=
  SEASparsePartialWork.budget
    (prices csharp height degree (SEASparsePartialCore.coefficientHeight coefficientBits rows columns dx dy)
      (SEASparsePartialCore.exponentBits rows columns)) coefficientBits rows columns dx dy

theorem complete_bounded (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Bounded (Valid p initial.length) (Invariant p initial)
      (budget csharp height initial.length bits input.length columns dx dy)
      (compute csharp p initial x y dx dy input) :=
  SEASparsePartialWork.compute_bounded _ _ _ _ columns bits dx dy input bounded
    (safe csharp p height _ _ within initial canonical positive) csharp x y hx hy

theorem always_returns (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Total (Invariant p initial) (compute csharp p initial x y dx dy input) :=
  SEASparsePartialWork.compute_total _ _ _ _ columns bits dx dy input bounded
    (safe csharp p height _ _ within initial canonical positive) csharp x y hx hy

theorem complete_derivative (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAStateResult.Ensures (fun answer => Valid p initial.length answer ∧ decode p initial answer=
      SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom _) (SEAElkiesPartialLayout.cells 0 input)))
        (decode p initial x) (decode p initial y)) (Invariant p initial)
      (compute csharp p initial x y dx dy input) :=
  SEASparsePartialSemantics.complete_derivative _ _ _ _ columns bits dx dy input bounded
    (meaning csharp p height _ _ within initial canonical positive) csharp x y hx hy

theorem canonical_decode_injective (p : Nat) [Fact (Nat.Prime p)] (initial first second : List Int)
    (hf : Valid p initial.length first) (hs : Valid p initial.length second)
    (equal : decode p initial first=decode p initial second) : first=second := by
  have congruent := AdjoinRoot.mk_eq_mk.mp equal
  have remainders := Polynomial.mod_eq_of_dvd_sub congruent
  change denote p first % denote p (initial++[1])=denote p second % denote p (initial++[1]) at remainders
  rw [SchoofReferencePowerWork.small_fixed p initial first 1 (by simp) hf.2,
    SchoofReferencePowerWork.small_fixed p initial second 1 (by simp) hs.2] at remainders
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p first second remainders
  simpa only [hf.1,hs.1] using arrays

theorem host_results_agree (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (left right : Cache) (hl : Invariant p initial left) (hr : Invariant p initial right)
    (first second : List Int)
    (returnedLeft : (compute false p initial x y dx dy input left).value=some first)
    (returnedRight : (compute true p initial x y dx dy input right).value=some second) : first=second := by
  have firstLaw := (complete_derivative false p height within initial canonical positive x y hx hy dx dy columns bits input bounded left hl).2 first returnedLeft
  have secondLaw := (complete_derivative true p height within initial canonical positive x y hx hy dx dy columns bits input bounded right hr).2 second returnedRight
  exact canonical_decode_injective p initial first second firstLaw.1 secondLaw.1 (firstLaw.2.trans secondLaw.2.symm)

theorem from_input_closed (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    let setup := SEAQuotientConstructionWork.execute csharp p initial
    let result := compute csharp p initial x y dx dy input setup.cache
    ∃ answer, result.value=some answer ∧ Valid p initial.length answer ∧ Invariant p initial result.state ∧
      setup.cost+result.cost ≤ SEAQuotientConstructionWork.budget height initial.length+
        budget csharp height initial.length bits input.length columns dx dy := by
  let setup := SEAQuotientConstructionWork.execute csharp p initial
  have initialized : Invariant p initial setup.cache := SEAQuotientArithmeticWork.initialized_cache csharp p initial positive
  obtain ⟨answer,returned⟩ := always_returns csharp p height within initial canonical positive x y hx hy dx dy columns bits input bounded setup.cache initialized
  have body := complete_bounded csharp p height within initial canonical positive x y hx hy dx dy columns bits input bounded
  have setupCost := SEAQuotientConstructionWork.complete_cost csharp p height within initial canonical
  refine ⟨answer,returned,(body.2 _ initialized).2 answer returned,(body.2 _ initialized).1,?_⟩
  have cost := body.1 _ initialized
  exact Nat.add_le_add setupCost cost

theorem host_options_agree (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (x y : List Int) (hx : Valid p initial.length x) (hy : Valid p initial.length y)
    (dx dy columns bits : Nat) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (left right : Cache) (hl : Invariant p initial left) (hr : Invariant p initial right) :
    (compute false p initial x y dx dy input left).value=(compute true p initial x y dx dy input right).value := by
  obtain ⟨first,hf⟩ := always_returns false p height within initial canonical positive x y hx hy dx dy columns bits input bounded left hl
  obtain ⟨second,hs⟩ := always_returns true p height within initial canonical positive x y hx hy dx dy columns bits input bounded right hr
  rw [hf,hs]
  exact congrArg some (host_results_agree p height within initial canonical positive x y hx hy dx dy columns bits input bounded left right hl hr first second hf hs)

end Cryptopals.SEAQuotientPartialWork
