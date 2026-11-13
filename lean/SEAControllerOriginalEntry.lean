import SEAControllerTotalWork
import SEAObservationEntryWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only original curve/field/default-budget validation and the
complete selected-prefix controller. Rejected/aborted entry runs no core.
Actual primality is a mathematical domain, not inferred from a Boolean.
The selector fee and its ready/wide proof remain the explicit R8 join.
Random sampler rejection and whole-challenge probability are delegated. -/
namespace Cryptopals.SEAControllerOriginalEntry

open SEAObservationStepContext SchoofPrimeResidue SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAObservationCollectionProgram (State initial)

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  entry : SEAObservationEntryWork.Report
  core : Option SEAControllerCompletionProgram.Report
  result : Except Unit (Int × Nat)
  state : State
  work : Nat
  retained : Nat

def limit (raw : Option Int) : Nat := (SEAObservationEntryWork.matchingValue p raw).toNat

noncomputable def compute (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p)) : Report :=
  let entry := SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables
  if entry.accepted then
    let core := SEAControllerCompletionProgram.compute config (limit (p := p) raw) selected
    ⟨entry, some core, core.result, core.state, entry.work+core.work+3, core.retained⟩
  else ⟨entry, none, .error (), initial, entry.work+1, 0⟩

noncomputable def budget (config : Configuration p) (raw : Option Int) (rounds cap : Nat) (selected : List (Auxiliary p)) : Nat :=
  SEAObservationEntryWork.budget p config.a config.b raw rounds cap+
    SEAControllerTotalWork.budget config selected (limit (p := p) raw)+3

attribute [local irreducible] SEAObservationEntryWork.compute SEAControllerCompletionProgram.compute
  SEAObservationEntryWork.budget SEAControllerTotalWork.budget

theorem entry_exact (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p)) :
    (compute config raw rounds cap tables selected).entry =
      SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables := by
  unfold compute
  dsimp only
  split <;> rfl

theorem primality_once (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p)) :
    (compute config raw rounds cap tables selected).entry.primalityCalls =
      if (SEAObservationCurveEntry.compute config.csharp p config.a config.b).accepted then 1 else 0 := by
  rw [entry_exact]
  exact SEAObservationEntryWork.calls_exactly_once config.csharp p config.a config.b raw rounds cap tables

theorem rejected_no_core (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p))
    (rejected : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = false) :
    (compute config raw rounds cap tables selected).core = none ∧
      (compute config raw rounds cap tables selected).result = .error () ∧
      (compute config raw rounds cap tables selected).work =
        (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).work+1 := by
  simp only [compute, rejected, Bool.false_eq_true, ↓reduceIte, and_self]

theorem complete_cost (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p))
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton selected)) :
    (compute config raw rounds cap tables selected).work+(compute config raw rounds cap tables selected).retained ≤
      budget config raw rounds cap selected := by
  have entry := SEAObservationEntryWork.complete_cost config.csharp p config.a config.b raw rounds cap tables wordWidth
  have core := SEAControllerTotalWork.complete_cost config (limit (p := p) raw) selected ready wide
  unfold compute
  dsimp only
  split <;> dsimp only [budget] <;> omega

theorem accepted_completes (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (selected : List (Auxiliary p))
    (accepted : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true)
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton selected)) :
    ∃ value, (compute config raw rounds cap tables selected).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  simpa only [compute, accepted, ↓reduceIte] using
    SEAControllerCompletionMeaning.completes config (limit (p := p) raw) selected ready wide

end Cryptopals.SEAControllerOriginalEntry
