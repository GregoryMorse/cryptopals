import SEAResolvePreludeWork

set_option autoImplicit false
set_option Elab.async false

/-! The literal resolve branch schedule, including verified-mode
deferral, the computed singleton/remaining split and full modulus loop.
Argument/arithmetic failure remains distinct from ordinary fast deferral. -/
namespace Cryptopals.SEAResolveProgramWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion SEAControllerSingletonState59

structure Report where
  result : Except Unit (Option Int)
  counter : Nat
  work : Nat

def compute (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) : Report :=
  if verified && !certifiedComplete then ⟨.ok none, 0, 5⟩ else
    let partitioned := SEACrtSingletonWork.compute csharp observations
    match partitioned.result with
    | none => ⟨.error (), 0, partitioned.work+5⟩
    | some (state, remaining) =>
        let full := SEARestrictionProductWork.run remaining state.2
        let paid := partitioned.work+full.work+SEAResolvePreludeWork.guardsCost state.2 full.value bound points.length+4
        if 2*bound < state.2 then
          let centered := SEAResolvePreludeWork.center state.1 state.2 bound
          ⟨.ok (some centered.value), 0, paid+centered.work+2⟩
        else if full.value ≤ 2*bound ∨ points=[] ∨ verified=true then ⟨.ok none, 0, paid+1⟩
        else match points with
          | [] => ⟨.ok none, 0, paid+1⟩
          | first :: rest =>
              let matched := SEAResolvedMatchingWork.compute csharp p a b first rest state.1 state.2 bound remaining limit
              ⟨matched.result, matched.counter, paid+matched.work+3⟩

def budget (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) : Nat :=
  let state := singleState observations
  let remaining := restrictions observations
  SEACrtSingletonWork.budget observations+SEARestrictionProductWork.budget state.2 remaining+
    SEAResolvePreludeWork.guardsCost state.2 (SEAControllerPrimePartition59.product observations) bound points.length+
    SEAResolvePreludeWork.centerBudget state.1 state.2 bound+
    SEAResolvedMatchingWork.budget p state.1 state.2 bound remaining limit points.tail.length+7

theorem verified_defers (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) :
    (compute csharp true false p a b points observations bound limit).result=.ok none := rfl

end Cryptopals.SEAResolveProgramWork
