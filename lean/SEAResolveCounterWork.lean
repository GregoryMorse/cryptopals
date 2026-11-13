import SEAResolveCompleteWork

set_option autoImplicit false
set_option Elab.async false

/-! Source resolve counters, host values and the exact cheap verified-mode
gate. The point-count bound includes only reached matching/filter work;
the original point scan belongs to the once-only controller entry. -/
namespace Cryptopals.SEAResolveCounterWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion SEAControllerSingletonState59
open SEAResolveProgramWork

def outcome (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) :=
  ((compute csharp verified certifiedComplete p a b points observations bound limit).result,
   (compute csharp verified certifiedComplete p a b points observations bound limit).counter)

def modeBudget (verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) : Nat :=
  if verified && !certifiedComplete then 5 else budget p a b points observations bound limit

theorem counter_bound (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) :
    (compute csharp verified certifiedComplete p a b points observations bound limit).counter ≤ points.length*limit := by
  unfold compute
  split
  · simp
  · dsimp only
    rw [SEACrtSingletonWork.source_result csharp observations ready]
    dsimp only
    split
    · simp
    · split
      · simp
      · cases points with
        | nil => simp
        | cons first rest =>
            simpa only [SEAFilteredSelectionWork.maximum, List.length_cons, Nat.add_comm] using
              SEAResolvedMatchingWork.counter_bound csharp p a b first rest (singleState observations).1
                (singleState observations).2 bound (restrictions observations) limit
                (SEAResolveCrtDomain.remaining_ready observations ready)

theorem verified_idle (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) :
    compute csharp true false p a b points observations bound limit = ⟨.ok none, 0, 5⟩ := rfl

theorem idle_mode_budget (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat) :
    modeBudget true false p a b points observations bound limit = 5 := rfl

theorem complete_mode_cost (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp verified certifiedComplete p a b points observations bound limit).work ≤
      modeBudget verified certifiedComplete p a b points observations bound limit := by
  unfold modeBudget
  split
  · rename_i gated
    simp only [compute, gated, ite_true]
    exact Nat.le_refl 5
  · exact SEAResolveCompleteWork.complete_cost csharp verified certifiedComplete p a b aCanonical bCanonical
      points observations bound limit ready nonempty

theorem host_agreement (verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) :
    outcome false verified certifiedComplete p a b points observations bound limit =
      outcome true verified certifiedComplete p a b points observations bound limit := by
  unfold outcome
  simp only [compute, SEACrtSingletonWork.source_result false observations ready,
    SEACrtSingletonWork.source_result true observations ready]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · cases points with
        | nil => rfl
        | cons first rest =>
            exact SEAResolvedMatchingWork.host_agreement p a b first rest (singleState observations).1
              (singleState observations).2 bound (restrictions observations) limit
              (SEAResolveCrtDomain.remaining_ready observations ready)

end Cryptopals.SEAResolveCounterWork
