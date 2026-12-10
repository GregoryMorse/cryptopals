import Fault66FiniteHostCoverage
import OverapproximatedAbortBound

set_option autoImplicit false
set_option Elab.async false

/-! The finite table model declares failure if any reserved sampler slot
exhausts. An on-demand host need not visit that slot. Its actual failure set
is nevertheless bounded by the model's failure set if the two results agree
whenever none of the reserved slots exhausts. -/
namespace Cryptopals.Fault66SyntheticAbortTransfer

open MeasureTheory
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.OverapproximatedAbortBound

theorem actual_failure_of_synthetic_abort
    {Ω : Type*} {G : Type}
    [MeasurableSpace Ω] [AddCommGroup G] [DecidableEq G]
    (P : Measure Ω) [IsFiniteMeasure P]
    (abort : Set Ω) (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (base publicPoint : G) (actualResult : Ω → Option Nat)
    (secret : Nat) (limit : ℝ)
    (abortFlag : ∀ run, samplerFailed run = true ↔ run ∈ abort)
    (cleanAgreement : ∀ run ∉ abort,
      actualResult run = modeledHostResult samplerFailed points
        target observe base publicPoint run)
    (modelBound : P.real {run | modeledHostResult samplerFailed points
      target observe base publicPoint run ≠ some secret} ≤ limit) :
    P.real {run | actualResult run ≠ some secret} ≤ limit := by
  apply actual_bad_at_most P abort actualResult
    (modeledHostResult samplerFailed points target observe
      base publicPoint) secret limit ?_ cleanAgreement modelBound
  intro run inAbort
  have flagged : samplerFailed run = true := (abortFlag run).2 inAbort
  simp [modeledHostResult, flagged]

end Cryptopals.Fault66SyntheticAbortTransfer
