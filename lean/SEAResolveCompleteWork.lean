import SEAResolveProgramWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete arithmetic price and error exclusion of the actual resolve
call. Its budget uses the original observation/point inputs, not an
accepted matching transcript or an unpriced reconstruction callback. -/
namespace Cryptopals.SEAResolveCompleteWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion SEAControllerSingletonState59
open SEAResolveProgramWork

theorem complete_cost (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp verified certifiedComplete p a b points observations bound limit).work ≤ budget p a b points observations bound limit := by
  have partitioned := SEACrtSingletonWork.complete_cost csharp observations
  have full := SEARestrictionProductWork.complete_cost (restrictions observations) (singleState observations).2
  have centered := SEAResolvePreludeWork.center_complete_cost (singleState observations).1 (singleState observations).2 bound
  unfold compute
  split
  · dsimp only [budget]; omega
  · dsimp only
    rw [SEACrtSingletonWork.source_result csharp observations ready]
    dsimp only
    rw [SEAResolveCrtDomain.computed_full_product observations]
    split
    · dsimp only [budget]; omega
    · split
      · dsimp only [budget]; omega
      · cases points with
        | nil => dsimp only [budget]; omega
        | cons first rest =>
            have remainingReady := SEAResolveCrtDomain.remaining_ready observations ready
            have remainingNonempty : ∀ item ∈ restrictions observations, 1 ≤ item.candidates.length :=
              fun item member => nonempty item (List.mem_filter.mp member).1
            have matched := SEAResolvedMatchingWork.complete_cost csharp p a b aCanonical bCanonical first rest
              (singleState observations).1 (singleState observations).2 bound (restrictions observations) limit remainingReady remainingNonempty
            dsimp only [budget, List.length_cons, List.tail_cons]
            omega

theorem no_error (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) (canonical : SEAMatchRestrictionWork.Canonical observations) :
    (compute csharp verified certifiedComplete p a b points observations bound limit).result ≠ .error () := by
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
            have canonicalState := SEAResolveCrtDomain.single_canonical csharp observations ready
            exact SEAResolvedMatchingWork.no_error csharp p a b first rest (singleState observations).1 (singleState observations).2 bound
              (restrictions observations) limit (by omega) (SEAResolveCrtDomain.remaining_ready observations ready)
              (SEAResolveCrtDomain.remaining_canonical observations canonical)

end Cryptopals.SEAResolveCompleteWork
