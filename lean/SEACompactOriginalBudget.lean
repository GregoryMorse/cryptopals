import SEACompactGeneratedAuxiliary
import SEAOriginalGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! The original SEA report has an all-outcome budget with the compact
selector cutoff. Admission, typed selection, and the completion controller
are the existing computations. -/
namespace Cryptopals.SEACompactOriginalBudget

open SchoofCompactPrimeBound (cutoff cutoff_strictly_smaller)
open SchoofOddSelectorPublic (curveCutoff)
open SEAObservationStepContext (Configuration)
open SEAOriginalGeneratedEntry (Input Valid configuration)
open SEAControllerGeneratedEntry (target rawSelector selected)

open SchoofSelectorUniformPrices SchoofOddSelectorProgram in
theorem selector_budget_mono (csharp : Bool) (field target lower upper : Nat) (within : lower ≤ upper) :
    SchoofOddSelectorWork.budget csharp field target lower ≤
      SchoofOddSelectorWork.budget csharp field target upper := by
  have modulus : modulusCap target lower ≤ modulusCap target upper :=
    Nat.add_le_add_left (Nat.mul_le_mul_left (2 * target) within) 1
  have checked : checkedPrice target lower (fuel target) ≤ checkedPrice target upper (fuel target) := by
    have guard := fee_mono _ (2 * target) _ (2 * target) modulus le_rfl
    unfold checkedPrice testCost
    omega
  have step : stepPrice csharp field target lower (fuel target) ≤
      stepPrice csharp field target upper (fuel target) := by
    have searched := auxiliary_budget_mono csharp field lower upper within
    have multiplied := fee_mono _ lower _ upper modulus within
    unfold stepPrice auxiliaryPrice productCost
    omega
  have terminal : terminalPrice target lower (fuel target) ≤ terminalPrice target upper (fuel target) := by
    unfold terminalPrice
    omega
  have iterations := Nat.mul_le_mul_left (SchoofOddSelectorProgram.fuel target) step
  unfold SchoofOddSelectorWork.budget
  omega

variable {p : Nat} [Fact (Nat.Prime p)]

private theorem sum_map_bound {A : Type*} (values : List A) (cost : A → Nat) (price : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ price) : (values.map cost).sum ≤ values.length * price := by
  induction values with
  | nil => simp
  | cons first rest ih =>
    have head := bounded first List.mem_cons_self
    have tail := ih (fun value member => bounded value (List.mem_cons_of_mem first member))
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
    omega

theorem relation_work_sum (config : Configuration p)
    (room : config.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ((selected config).map (fun step => (SEAElkiesRelationWork.compute config.csharp p step.ell
        config.integerRelation config.verification config.route).work)).sum ≤
      SchoofOddSelectorProgram.fuel (target config) *
        CurveGeneratorOriginalBounds.generatorPrice p (cutoff p) config.verification := by
  obtain ⟨_, steps, ready, exactSelection⟩ := SEACompactGeneratedAuxiliary.selected_ready config room
  have length : (selected config).length ≤ SchoofOddSelectorProgram.fuel (target config) := by
    rw [exactSelection]
    exact ready.length
  exact (sum_map_bound _ _ _ (fun step member =>
    SEACompactGeneratedAuxiliary.generator_work config step member room)).trans
      (Nat.mul_le_mul_right _ length)

private theorem skeleton_wide (config : Configuration p) (values : List Nat)
    (steps : List (SchoofPrimeResidue.Auxiliary p))
    (ready : SchoofGeneratedAuxiliaryPrefix.ReadyPrefix config.csharp (target config) (cutoff p) values steps) :
    2 * target config < SEAControllerPrimePartition59.product (SEAControllerObservationDomain.skeleton steps) := by
  simpa only [SEAControllerPrimePartition59.product, SEAControllerObservationDomain.skeleton,
    List.map_map, Function.comp_def, Int.toNat_natCast] using ready.wide

noncomputable def controllerBudget (config : Configuration p) (raw : Option Int) (rounds cap : Nat) : Nat :=
  SEAObservationEntryWork.budget p config.a config.b raw rounds cap +
    SchoofOddSelectorWork.budget config.csharp p (target config) (cutoff p) +
    SEAControllerTotalWork.budget config (selected config) (SEAControllerOriginalEntry.limit (p := p) raw) + 8

attribute [local irreducible] SEAObservationEntryWork.compute SEAControllerCompletionProgram.compute
  SEAObservationEntryWork.budget SEAControllerTotalWork.budget

theorem controller_complete_cost (config : Configuration p) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3))
    (room : config.csharp = true → 4 * cutoff p ≤ 2147483647) :
    (SEAControllerGeneratedEntry.compute config raw rounds cap tables).work +
      (SEAControllerGeneratedEntry.compute config raw rounds cap tables).retained ≤
      controllerBudget config raw rounds cap := by
  obtain ⟨values, steps, ready, exactSelection⟩ := SEACompactGeneratedAuxiliary.selected_ready config room
  have entry := SEAObservationEntryWork.complete_cost config.csharp p config.a config.b raw rounds cap tables wordWidth
  have core := SEAControllerTotalWork.complete_cost config (SEAControllerOriginalEntry.limit (p := p) raw)
    steps ready.ready (skeleton_wide config values steps ready)
  have selector := ready.work
  unfold SEAControllerGeneratedEntry.compute controllerBudget
  dsimp only
  rw [exactSelection]
  split
  · simp only [rawSelector, ready.raw.returned, ready.converted]
    omega
  · dsimp only
    omega

theorem controller_budget_le (config : Configuration p) (raw : Option Int) (rounds cap : Nat) :
    controllerBudget config raw rounds cap ≤ SEAControllerGeneratedEntry.budget config raw rounds cap := by
  have within : cutoff p ≤ curveCutoff p := (cutoff_strictly_smaller p).le
  have selector := selector_budget_mono config.csharp p (target config) (cutoff p) (curveCutoff p) within
  unfold controllerBudget SEAControllerGeneratedEntry.budget
  omega

noncomputable def budget (p : Nat) [Fact (Nat.Prime p)] (input : Input) (raw : Option Int) (rounds cap : Nat) : Nat :=
  if valid : Valid (p := p) input then
    controllerBudget (configuration input valid) raw rounds cap
  else SEAObservationEntryWork.budget p input.a input.b raw rounds cap + 1

theorem complete_cost (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3))
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647) :
    (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).work +
      (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).retained ≤
      budget p input raw rounds cap := by
  by_cases valid : Valid (p := p) input
  · simpa only [SEAOriginalGeneratedEntry.compute, budget, Valid, valid, ↓reduceDIte, configuration] using
      controller_complete_cost (configuration input valid) raw rounds cap tables wordWidth room
  · have entry := SEAObservationEntryWork.complete_cost input.csharp p input.a input.b raw rounds cap tables wordWidth
    simp only [SEAOriginalGeneratedEntry.compute, budget, valid, ↓reduceDIte, Nat.add_zero]
    omega

theorem budget_le (input : Input) (raw : Option Int) (rounds cap : Nat) :
    budget p input raw rounds cap ≤ SEAOriginalGeneratedEntry.budget (p := p) input raw rounds cap := by
  by_cases valid : Valid (p := p) input
  · simpa only [budget, SEAOriginalGeneratedEntry.budget, Valid, valid, ↓reduceDIte] using
      controller_budget_le (configuration input valid) raw rounds cap
  · simp only [budget, SEAOriginalGeneratedEntry.budget, valid, ↓reduceDIte, le_refl]

theorem accepted_completes (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted = true)
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) := by
  have valid : Valid (p := p) input := ((SEAObservationEntryWork.accepted_iff _ _ _ _ _ _ _ _).mp accepted).1
  let config := configuration input valid
  have acceptedEntry :
      (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true := accepted
  obtain ⟨values, steps, ready, _⟩ := SEACompactGeneratedAuxiliary.selected_ready config room
  have completed : ∃ value, (SEAControllerGeneratedEntry.compute config raw rounds cap tables).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
    simpa only [SEAControllerGeneratedEntry.compute, acceptedEntry, ↓reduceIte,
      rawSelector, ready.raw.returned, ready.converted] using
      SEAControllerCompletionMeaning.completes config (SEAControllerOriginalEntry.limit (p := p) raw)
        steps ready.ready (skeleton_wide config values steps ready)
  simpa only [SEAOriginalGeneratedEntry.compute, Valid, valid, ↓reduceDIte, config, configuration] using completed

theorem accepted_native_selection (input : Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted = true)
    (bits : p.size ≤ 3817) (terms : input.verification ≤ 512) :
    ∃ valid : Valid (p := p) input,
      let config := configuration input valid
      ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix config.csharp (target config) (cutoff p) values steps ∧
        selected config = steps ∧
        (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).selector = some (rawSelector config) ∧
        ∀ step ∈ steps, SEAEtaEntryDomains.NativeDomain 2147483647
          (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) := by
  have valid : Valid (p := p) input := ((SEAObservationEntryWork.accepted_iff _ _ _ _ _ _ _ _).mp accepted).1
  let config := configuration input valid
  have acceptedEntry :
      (SEAObservationEntryWork.compute config.csharp p config.a config.b raw rounds cap tables).accepted = true := accepted
  obtain ⟨values, steps, ready, exactSelection, native⟩ :=
    SEACompactGeneratedAuxiliary.native_prefix_supported config bits terms
  have selector : (SEAControllerGeneratedEntry.compute config raw rounds cap tables).selector =
      some (rawSelector config) := by
    simp only [SEAControllerGeneratedEntry.compute, acceptedEntry, ↓reduceIte,
      rawSelector, ready.raw.returned, ready.converted]
  exact ⟨valid, values, steps, ready, exactSelection, by
    simpa only [SEAOriginalGeneratedEntry.compute, Valid, valid, ↓reduceDIte, config] using selector, native⟩

end Cryptopals.SEACompactOriginalBudget
