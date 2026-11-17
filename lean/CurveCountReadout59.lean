import SchoofOriginalGeneratedEntry
import SEAOriginalGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! Complete prime-field counting routes. A bounded preliminary sampler may
abort; it cannot turn a certified prime-field input into a missing count.
The fallback generates its own auxiliary prefix and torsion computations. -/
namespace Cryptopals.CurveCountReadout59

structure Report where
  result : Option Int
  work : Nat
  retained : Nat

def complete (first : Report) (next : Unit → Report) : Report :=
  match first.result with
  | some value => ⟨some value, first.work + 1, first.retained⟩
  | none =>
      let second := next ()
      ⟨second.result, first.work + second.work + 1, first.retained + second.retained⟩

theorem complete_result (first : Report) (next : Unit → Report) (actual : Int)
    (firstSafe : first.result = some actual ∨ first.result = none)
    (secondExact : (next ()).result = some actual) :
    (complete first next).result = some actual := by
  rcases firstSafe with success | absent
  · simp only [complete, success]
  · simpa only [complete, absent] using secondExact

theorem complete_work (first : Report) (next : Unit → Report) :
    (complete first next).work + (complete first next).retained ≤
      first.work + first.retained + (next ()).work + (next ()).retained + 1 := by
  unfold complete
  cases returned : first.result <;> dsimp only <;> omega

variable {p height : Nat} [Fact (Nat.Prime p)]
open SchoofCheckedCounterWork (Input configuration configuration_elliptic)

noncomputable def fallback (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input) : Report :=
  if valid : SchoofCurveGuardWork.accepts p input.a input.b = true then
    let := configuration_elliptic input valid
    let core := SchoofCounterGeneratedCore.count (configuration input valid)
      (SchoofOriginalGeneratedEntry.selector_room input supported)
    ⟨core.result, SchoofCurveGuardWork.cost p input.a input.b + core.work + 1, core.retained⟩
  else ⟨none, SchoofCurveGuardWork.cost p input.a input.b + 1, 0⟩

noncomputable def fallbackBudget (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input) : Nat :=
  SchoofCurveGuardWork.budget height height + 1 +
    if valid : SchoofCurveGuardWork.accepts p input.a input.b = true then
      let := configuration_elliptic input valid
      SchoofCounterGeneratedCore.budget (configuration input valid)
        (SchoofOriginalGeneratedEntry.selector_room input supported)
    else 0

attribute [local irreducible] SchoofCounterGeneratedCore.count SchoofCounterGeneratedCore.budget
  SchoofOriginalGeneratedEntry.compute SchoofOriginalGeneratedEntry.budget
  SEAOriginalGeneratedEntry.compute SEAOriginalGeneratedEntry.budget

theorem fallback_result (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (valid : SchoofCurveGuardWork.accepts p input.a input.b = true) :
    (fallback input supported).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) := by
  let := configuration_elliptic input valid
  simpa only [fallback, valid, ↓reduceDIte, configuration] using
    SchoofCounterGeneratedCore.actual_order (configuration input valid)
      (SchoofOriginalGeneratedEntry.selector_room input supported)

theorem fallback_work (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input) :
    (fallback input supported).work + (fallback input supported).retained ≤ fallbackBudget input supported := by
  have guard := SchoofCurveGuardWork.cost_bound p height height input.within input.a input.b input.aBound input.bBound
  by_cases valid : SchoofCurveGuardWork.accepts p input.a input.b = true
  · let := configuration_elliptic input valid
    have core := SchoofCounterGeneratedCore.complete_cost (configuration input valid)
      (SchoofOriginalGeneratedEntry.selector_room input supported)
    simp only [fallback, fallbackBudget, valid, ↓reduceDIte]
    omega
  · simp only [fallback, fallbackBudget, valid, Bool.false_eq_true, ↓reduceDIte]
    omega

noncomputable def classical (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Report :=
  let first := SchoofOriginalGeneratedEntry.compute input supported rounds cap tables
  complete ⟨first.result, first.work, first.retained⟩ (fun _ => fallback input supported)

theorem classical_first_safe (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) ∨
    (SchoofOriginalGeneratedEntry.compute input supported rounds cap tables).result = none := by
  by_cases accepted : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap tables).accepted = true
  · exact Or.inl (SchoofOriginalGeneratedEntry.accepted_order input supported rounds cap tables accepted)
  · exact Or.inr (SchoofOriginalGeneratedEntry.rejected_no_core input supported rounds cap tables
      (Bool.eq_false_iff.mpr accepted)).2.1

theorem classical_result (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (valid : SchoofCurveGuardWork.accepts p input.a input.b = true) :
    (classical input supported rounds cap tables).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) :=
  complete_result _ _ _ (classical_first_safe input supported rounds cap tables) (fallback_result input supported valid)

theorem classical_work (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3)) :
    (classical input supported rounds cap tables).work + (classical input supported rounds cap tables).retained ≤
      SchoofOriginalGeneratedEntry.budget input supported rounds cap + fallbackBudget input supported + 1 := by
  have first := SchoofOriginalGeneratedEntry.complete_cost input supported rounds cap tables wordWidth
  have second := fallback_work input supported
  exact (complete_work _ _).trans (by dsimp only; omega)

def seaValue : Except Unit (Int × Nat) → Option Int
  | .error _ => none
  | .ok value => some value.1

def seaFallbackInput (input : SEAOriginalGeneratedEntry.Input) :
    Input p (SEAObservationCurveEntry.height p input.a input.b) where
  csharp := input.csharp
  elementary := true
  oddOnly := false
  a := input.a
  b := input.b
  within := Nat.size_le.mp (SEAObservationCurveEntry.height_bounds p input.a input.b).1
  aBound := (SEAObservationCurveEntry.height_bounds p input.a input.b).2.1
  bBound := (SEAObservationCurveEntry.height_bounds p input.a input.b).2.2

omit [Fact (Nat.Prime p)] in
theorem sea_supported (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    SchoofOriginalGeneratedEntry.Supported (seaFallbackInput (p := p) input) := fun host => (supported host).1

noncomputable def sea (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Report :=
  let first := SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables
  complete ⟨seaValue first.result, first.work, first.retained⟩
    (fun _ => fallback (seaFallbackInput input) (sea_supported input raw supported))

theorem sea_first_safe (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    seaValue (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) ∨
    seaValue (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result = none := by
  by_cases accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted = true
  · obtain ⟨value, returned, exactValue⟩ := SEAOriginalGeneratedEntry.accepted_completes input raw rounds cap tables accepted supported
    exact Or.inl (by rw [returned]; exact congrArg some exactValue)
  · have rejected := (SEAOriginalGeneratedEntry.rejected_no_selection input raw rounds cap tables
      (Bool.eq_false_iff.mpr accepted)).2.2.1
    exact Or.inr (by rw [rejected]; rfl)

theorem sea_result (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (valid : SchoofCurveGuardWork.accepts p input.a input.b = true) :
    (sea input raw supported rounds cap tables).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) :=
  complete_result _ _ _ (sea_first_safe input raw supported rounds cap tables)
    (fallback_result (seaFallbackInput input) (sea_supported input raw supported) valid)

theorem sea_work (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3)) :
    (sea input raw supported rounds cap tables).work + (sea input raw supported rounds cap tables).retained ≤
      SEAOriginalGeneratedEntry.budget (p := p) input raw rounds cap +
      fallbackBudget (seaFallbackInput input) (sea_supported input raw supported) + 1 := by
  have first := SEAOriginalGeneratedEntry.complete_cost input raw rounds cap tables wordWidth supported
  have second := fallback_work (seaFallbackInput input) (sea_supported input raw supported)
  exact (complete_work _ _).trans (by dsimp only; omega)

end Cryptopals.CurveCountReadout59
