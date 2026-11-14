import SEAControllerOriginalEntry
import SchoofGeneratedAuxiliaryPrefix

set_option autoImplicit false
set_option Elab.async false

/-! Original entry -> actual bounded odd selection -> whole controller.
The selector is no longer a caller-supplied ready/wide input. Root value
is shared across selection and collection; the existing core prelude owns
its once-only arithmetic fee. Typed indices are a proof representation. -/
namespace Cryptopals.SEAControllerGeneratedEntry

open SEAObservationStepContext SchoofPrimeResidue
open SEAControllerExactCompletion SEAControllerPrimePartition59
open SchoofOddSelectorPublic (curveCutoff)

variable {p : Nat} [Fact (Nat.Prime p)]

def target (config : Configuration p) : Nat := 2*(SEAControllerCollectionEntry.root config).value+2

def rawSelector (config : Configuration p) := SchoofOddSelectorProgram.compute config.csharp p (target config)

def selected (config : Configuration p) : List (Auxiliary p) :=
  match (rawSelector config).result with
  | .error _ => []
  | .ok values => (SchoofAuxiliaryPrefix.convertPrefix p values).getD []

theorem target_bound (config : Configuration p) : target config ≤ 4*p := by
  have valid := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  have root := Nat.sqrt_le_self p
  unfold target
  rw [SEAControllerCollectionEntry.root_exact]
  omega

theorem generated (config : Configuration p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix (p := p) config.csharp (target config) (curveCutoff p) values steps ∧
      selected config = steps := by
  have valid := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  obtain ⟨values, steps, done⟩ := SchoofGeneratedAuxiliaryPrefix.curve_complete config.csharp (target config) valid.1 (target_bound config) room
  exact ⟨values, steps, done, by simp only [selected, rawSelector, done.raw.returned, done.converted, Option.getD_some]⟩

theorem ready_wide (config : Configuration p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    PrimeReady (SEAControllerObservationDomain.skeleton (selected config)) 1 ∧
      2*target config < product (SEAControllerObservationDomain.skeleton (selected config)) := by
  obtain ⟨values, steps, done, equal⟩ := generated config room
  rw [equal]
  refine ⟨done.ready, ?_⟩
  simpa only [product, SEAControllerObservationDomain.skeleton, List.map_map, Function.comp_def, Int.toNat_natCast] using done.wide

structure Report where
  entry : SEAObservationEntryWork.Report
  selector : Option SchoofOddSelectorProgram.Report
  core : Option SEAControllerCompletionProgram.Report
  result : Except Unit (Int × Nat)
  work : Nat
  retained : Nat

noncomputable def compute (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) : Report :=
  let entry := SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables
  if entry.accepted then
    let primes := rawSelector config
    match primes.result with
    | .error _ => ⟨entry, some primes, none, .error (), entry.work+primes.work+SEAControllerCollectionEntry.preludeCost config+2, 0⟩
    | .ok values =>
        match SchoofAuxiliaryPrefix.convertPrefix p values with
        | none => ⟨entry, some primes, none, .error (), entry.work+primes.work+SEAControllerCollectionEntry.preludeCost config+3, 0⟩
        | some steps =>
            let core := SEAControllerCompletionProgram.compute config (SEAControllerOriginalEntry.limit (p := p) raw) steps
            ⟨entry, some primes, some core, core.result, entry.work+primes.work+core.work+8, core.retained⟩
  else ⟨entry, none, none, .error (), entry.work+1, 0⟩

noncomputable def budget (config : Configuration p) (raw : Option Int) (rounds cap : Nat) : Nat :=
  SEAObservationEntryWork.budget p config.a config.b raw rounds cap+
    SchoofOddSelectorWork.budget config.csharp p (target config) (curveCutoff p)+
    SEAControllerTotalWork.budget config (selected config) (SEAControllerOriginalEntry.limit (p := p) raw)+8

attribute [local irreducible] SEAObservationEntryWork.compute SEAControllerCompletionProgram.compute
  SEAObservationEntryWork.budget SEAControllerTotalWork.budget

theorem rejected_no_selection (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (rejected : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = false) :
    (compute config raw rounds cap tables).selector = none ∧ (compute config raw rounds cap tables).core = none ∧
      (compute config raw rounds cap tables).result = .error () ∧
      (compute config raw rounds cap tables).work = (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).work+1 := by
  simp only [compute, rejected, Bool.false_eq_true, ↓reduceIte, and_self]

theorem complete_cost (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (compute config raw rounds cap tables).work+(compute config raw rounds cap tables).retained ≤ budget config raw rounds cap := by
  obtain ⟨values, steps, done, equal⟩ := generated config room
  have entry := SEAObservationEntryWork.complete_cost config.csharp p config.a config.b raw rounds cap tables wordWidth
  have wide : 2*target config < product (SEAControllerObservationDomain.skeleton steps) := by
    simpa only [product, SEAControllerObservationDomain.skeleton, List.map_map, Function.comp_def, Int.toNat_natCast] using done.wide
  have core := SEAControllerTotalWork.complete_cost config (SEAControllerOriginalEntry.limit (p := p) raw) steps done.ready wide
  have selector := done.work
  unfold compute budget
  dsimp only
  rw [equal]
  split
  · simp only [rawSelector, done.raw.returned, done.converted]
    omega
  · dsimp only
    omega

theorem accepted_completes (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ value, (compute config raw rounds cap tables).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  obtain ⟨values, steps, done, _⟩ := generated config room
  have wide : 2*target config < product (SEAControllerObservationDomain.skeleton steps) := by
    simpa only [product, SEAControllerObservationDomain.skeleton, List.map_map, Function.comp_def, Int.toNat_natCast] using done.wide
  simpa only [compute, accepted, ↓reduceIte, rawSelector, done.raw.returned, done.converted] using
    SEAControllerCompletionMeaning.completes config (SEAControllerOriginalEntry.limit (p := p) raw) steps done.ready wide

end Cryptopals.SEAControllerGeneratedEntry
