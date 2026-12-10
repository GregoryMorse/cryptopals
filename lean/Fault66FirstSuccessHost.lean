import Fault66FirstSuccessSplit
import Fault66FiniteHostCoverage

set_option autoImplicit false
set_option Elab.async false

/-! The canonical on-demand first-success prefix is observationally equal
to the complete tape at the whole modeled host-result boundary. -/
namespace Cryptopals.Fault66FirstSuccessHost

open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66FirstSuccessSplit

noncomputable def consumedPoints {Ω : Type*} {G : Type}
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (run : Ω) (stage : Nat) : List G :=
  (firstSuccessSplit (target run stage) (observe run stage)
    (points run stage)).1

theorem consumed_reconstructs {Ω : Type*} {G : Type}
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (run : Ω) (stage : Nat) :
    consumedPoints points target observe run stage ++
      (firstSuccessSplit (target run stage) (observe run stage)
        (points run stage)).2 = points run stage :=
  split_reconstructs (target run stage) (observe run stage)
    (points run stage)

theorem consumed_length_le {Ω : Type*} {G : Type}
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (run : Ω) (stage : Nat) :
    (consumedPoints points target observe run stage).length ≤
      (points run stage).length := by
  have reconstructed := consumed_reconstructs points target observe
    run stage
  have lengthEq := congrArg List.length reconstructed
  simp only [List.length_append] at lengthEq
  omega

theorem consumed_completed {Ω : Type*} {G : Type}
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (run : Ω) (stage : Nat) :
    (scan (target run stage) (observe run stage)
      (consumedPoints points target observe run stage)).isSome ∨
      (consumedPoints points target observe run stage).length =
        (points run stage).length :=
  split_completed (target run stage) (observe run stage)
    (points run stage)

theorem first_success_modeled_result_eq
    {Ω : Type*} {G : Type} [AddCommGroup G] [DecidableEq G]
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (base publicPoint : G) (run : Ω) :
    modeledHostResult samplerFailed
      (consumedPoints points target observe)
      target observe base publicPoint run =
    modeledHostResult samplerFailed points target observe
      base publicPoint run := by
  cases failed : samplerFailed run with
  | true => simp [modeledHostResult, failed]
  | false =>
      simp only [modeledHostResult, failed, Bool.false_eq_true,
        ↓reduceIte]
      exact recover_scalar_first_success_agree
        (points run) (target run) (observe run)
        base publicPoint

end Cryptopals.Fault66FirstSuccessHost
