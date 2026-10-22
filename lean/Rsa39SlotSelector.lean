import Rsa39ObservedAbort
import Rsa39PartialStop

/-!
Finite optional stopped-offset selection for one concrete Challenge 39
entropy-call slot. A slot may not be visited; if it is, its time, byte
offset, and source sampler parameters are determined by the consumed prefix.
-/

namespace Cryptopals.Rsa39SlotSelector

open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39ExecutionOrder
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39SamplerCallSchedule
open Cryptopals.Rsa39EventBudget
open Cryptopals.Rsa39PartialStop
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def validFiniteSpec
    (pair : Fin (2^1024 + 1) × Fin 130) : Prop :=
  ∃ H M : Nat,
    256^pair.2.val = H * (2 * M) ∧
    2^(Nat.size pair.1.val) = 2 * M ∧
    0 < H ∧ 0 < M ∧ M ≤ pair.1.val ∧
    pair.1.val < 2 * M

abbrev FiniteSpec :=
  {pair : Fin (2^1024 + 1) × Fin 130 // validFiniteSpec pair}

def FiniteSpec.toCallSpec (spec : FiniteSpec) : CallSpec :=
  ⟨spec.val.1.val, spec.val.2.val⟩

theorem finiteSpec_toCallSpec_injective :
    Function.Injective FiniteSpec.toCallSpec := by
  intro first second h
  apply Subtype.ext
  apply Prod.ext
  · apply Fin.ext
    exact congrArg CallSpec.bound h
  · apply Fin.ext
    exact congrArg CallSpec.width h

def finiteSpecOfTag (passes : Nat → Nat → Bool)
    (state : RunState) (slot : CallSlot) (spec : CallSpec)
    (hTag : tagKey passes state = some (slot, spec)) : FiniteSpec :=
  ⟨(⟨spec.bound, by
      have hBound := tagged_source_bound_le passes state slot spec hTag
      omega⟩,
    ⟨spec.width, by
      have hWidth := tagged_source_width_le passes state slot spec hTag
      omega⟩),
    callOfKeyPhase_sampler_parameters
      (keyPhaseAt passes state.answers) slot spec hTag⟩

theorem finiteSpecOfTag_eq (passes : Nat → Nat → Bool)
    (state : RunState) (slot : CallSlot) (spec : CallSpec)
    (hTag : tagKey passes state = some (slot, spec)) :
    (finiteSpecOfTag passes state slot spec hTag).toCallSpec = spec := rfl

abbrev SlotChoice := Fin (2^34) × Fin (2^50) × FiniteSpec

def visitChoice {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) (choice : SlotChoice) : Prop :=
  let state := runStateAt passes (fun index => bytes index ω)
    choice.1.val
  tagKey passes state = some (slot, choice.2.2.toCallSpec) ∧
    state.cursor = choice.2.1.val

theorem visitChoice_unique {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω)
    (first second : SlotChoice)
    (hFirst : visitChoice passes bytes slot ω first)
    (hSecond : visitChoice passes bytes slot ω second) :
    first = second := by
  have hStep : first.1.val = second.1.val :=
    slotSamplerFault_unique_step passes bytes ω slot
      first.1.val second.1.val
      first.2.2.toCallSpec second.2.2.toCallSpec
      hFirst.1 hSecond.1
  have hStepFin : first.1 = second.1 := Fin.ext hStep
  have hState : runStateAt passes (fun index => bytes index ω)
      first.1.val =
      runStateAt passes (fun index => bytes index ω)
        second.1.val := by rw [hStep]
  have hOffset : first.2.1 = second.2.1 := by
    apply Fin.ext
    rw [← hFirst.2, ← hSecond.2]
    exact congrArg RunState.cursor hState
  have hSpec : first.2.2 = second.2.2 := by
    apply finiteSpec_toCallSpec_injective
    have hTagFirst : tagKey passes
        (runStateAt passes (fun index => bytes index ω)
          second.1.val) =
          some (slot, first.2.2.toCallSpec) := by
      rw [← hState]
      exact hFirst.1
    have hTag := hTagFirst.symm.trans hSecond.1
    exact congrArg Prod.snd (Option.some.inj hTag)
  exact Prod.ext hStepFin (Prod.ext hOffset hSpec)

noncomputable def selectedSlot {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) : Option SlotChoice := by
  classical
  exact if h : ∃ choice, visitChoice passes bytes slot ω choice then
    some (Classical.choose h)
  else none

theorem selectedSlot_eq_some_iff {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) (choice : SlotChoice) :
    selectedSlot passes bytes slot ω = some choice ↔
      visitChoice passes bytes slot ω choice := by
  classical
  unfold selectedSlot
  by_cases h : ∃ selected, visitChoice passes bytes slot ω selected
  · simp only [dite_eq_left h, Option.some.injEq]
    constructor
    · intro hEqual
      rw [← hEqual]
      exact Classical.choose_spec h
    · intro hVisit
      exact visitChoice_unique passes bytes slot ω
        (Classical.choose h) choice (Classical.choose_spec h)
        hVisit
  · simp only [dite_eq_right h, reduceCtorEq, false_iff]
    exact fun hVisit => h ⟨choice, hVisit⟩

theorem visitChoice_eq_taggedNextCall {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) (choice : SlotChoice) :
    visitChoice passes bytes slot ω choice ↔
      taggedNextCall (chooseKey passes) (tagKey passes)
        (fun index => bytes index ω) choice.1.val sourceStart =
          some (choice.2.1.val,
            (slot, choice.2.2.toCallSpec)) := by
  simp only [visitChoice, taggedNextCall, runStateAt]
  cases hTag : tagKey passes
      (stateAt (chooseKey passes)
        (fun index => bytes index ω) choice.1.val sourceStart) with
  | none => simp
  | some tag =>
      obtain ⟨selectedSlot, selectedSpec⟩ := tag
      simp [Prod.mk.injEq, and_comm, and_assoc]

theorem selectedSlot_fiber_is_prefix
    {Ω : Type*} [MeasurableSpace Ω]
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (choice : SlotChoice) :
    ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      {ω | selectedSlot passes bytes slot ω = some choice} =
        pastBytes bytes choice.2.1.val ⁻¹' pastEvent := by
  obtain ⟨pastEvent, hMeasurable, hFiber⟩ :=
    tagKey_fiber_is_prefix passes bytes choice.1.val sourceStart
      choice.2.1.val slot choice.2.2.toCallSpec
  refine ⟨pastEvent, hMeasurable, ?_⟩
  rw [← hFiber]
  ext ω
  exact (selectedSlot_eq_some_iff passes bytes slot ω choice).trans
    (visitChoice_eq_taggedNextCall passes bytes slot ω choice)

noncomputable def finiteHM (spec : FiniteSpec) : Nat × Nat :=
  Classical.choose (show ∃ pair : Nat × Nat,
      256^spec.val.2.val = pair.1 * (2 * pair.2) ∧
      2^(Nat.size spec.val.1.val) = 2 * pair.2 ∧
      0 < pair.1 ∧ 0 < pair.2 ∧
      pair.2 ≤ spec.val.1.val ∧
      spec.val.1.val < 2 * pair.2 by
    obtain ⟨H, M, hRaw, hMask, hH, hM, hLower, hUpper⟩ :=
      spec.property
    exact ⟨(H, M), hRaw, hMask, hH, hM, hLower, hUpper⟩)

theorem finiteHM_valid (spec : FiniteSpec) :
    256^spec.val.2.val = (finiteHM spec).1 *
        (2 * (finiteHM spec).2) ∧
    2^(Nat.size spec.val.1.val) = 2 * (finiteHM spec).2 ∧
    0 < (finiteHM spec).1 ∧ 0 < (finiteHM spec).2 ∧
    (finiteHM spec).2 ≤ spec.val.1.val ∧
    spec.val.1.val < 2 * (finiteHM spec).2 := by
  exact Classical.choose_spec (show ∃ pair : Nat × Nat,
      256^spec.val.2.val = pair.1 * (2 * pair.2) ∧
      2^(Nat.size spec.val.1.val) = 2 * pair.2 ∧
      0 < pair.1 ∧ 0 < pair.2 ∧
      pair.2 ≤ spec.val.1.val ∧
      spec.val.1.val < 2 * pair.2 by
    obtain ⟨H, M, hRaw, hMask, hH, hM, hLower, hUpper⟩ :=
      spec.property
    exact ⟨(H, M), hRaw, hMask, hH, hM, hLower, hUpper⟩)

/-- A live tagged call has exactly one finite optional slot choice. This
exposes its source step, consumed-byte cursor and sampler specification for
later witness-transition and failure-event refinements. -/
theorem selectedSlot_of_live_tag {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) (steps : Nat) (spec : CallSpec)
    (hSteps : steps < 2^34)
    (hTag : tagKey passes
      (runStateAt passes (fun index => bytes index ω) steps) =
        some (slot, spec)) :
    ∃ choice : SlotChoice,
      selectedSlot passes bytes slot ω = some choice ∧
      choice.1.val = steps ∧
      choice.2.1.val =
        (runStateAt passes (fun index => bytes index ω) steps).cursor ∧
      choice.2.2.toCallSpec = spec := by
  let state := runStateAt passes (fun index => bytes index ω) steps
  let finiteSpec := finiteSpecOfTag passes state slot spec hTag
  let choice : SlotChoice :=
    (⟨steps, hSteps⟩,
      ⟨state.cursor, tagged_cursor_lt passes
        (fun index => bytes index ω) steps hSteps⟩,
      finiteSpec)
  refine ⟨choice, ?_, rfl, rfl,
    finiteSpecOfTag_eq passes state slot spec hTag⟩
  apply (selectedSlot_eq_some_iff passes bytes slot ω choice).2
  have hFiniteSpec : finiteSpec.toCallSpec = spec :=
    finiteSpecOfTag_eq passes state slot spec hTag
  refine ⟨?_, rfl⟩
  change tagKey passes state =
    some (slot, finiteSpec.toCallSpec)
  rw [hFiniteSpec]
  exact hTag

/-- Any observed key-controller tag lies within the finite call budget and
therefore has a corresponding selected slot without a separate step premise. -/
theorem selectedSlot_of_tag {Ω : Type*}
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (slot : CallSlot) (ω : Ω) (steps : Nat) (spec : CallSpec)
    (hTag : tagKey passes
      (runStateAt passes (fun index => bytes index ω) steps) =
        some (slot, spec)) :
    ∃ choice : SlotChoice,
      selectedSlot passes bytes slot ω = some choice ∧
      choice.1.val = steps ∧
      choice.2.1.val =
        (runStateAt passes (fun index => bytes index ω) steps).cursor ∧
      choice.2.2.toCallSpec = spec := by
  have hSteps : steps < 2^34 := by
    by_contra hTooLate
    have hBudget : 2^34 ≤ steps := by omega
    have hNone : tagKey passes
        (runStateAt passes (fun index => bytes index ω) steps) =
          none := by
      exact no_key_call_after_budget passes
        (fun index => bytes index ω) sourceStart steps hBudget
    rw [hNone] at hTag
    cases hTag
  exact selectedSlot_of_live_tag passes bytes slot ω steps spec
    hSteps hTag

/-- The genuine source-level abort event at any fixed candidate, witness,
or recheck slot has the same `2^-256` bound as one stopped sampler. The
optional selection contributes no factor for non-visits or adaptive bounds. -/
theorem slotSamplerFault_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (slot : CallSlot) :
    P.real {ω | slotSamplerFault passes bytes slot ω} ≤
      (1 : ℝ) / 2^256 := by
  classical
  let position : SlotChoice → Nat := fun choice => choice.2.1.val
  let bound : SlotChoice → Nat := fun choice => choice.2.2.val.1.val
  let width : SlotChoice → Nat := fun choice => choice.2.2.val.2.val
  let H : SlotChoice → Nat := fun choice => (finiteHM choice.2.2).1
  let M : SlotChoice → Nat := fun choice => (finiteHM choice.2.2).2
  have hLaw := optional_source_loop_abort_probability P bytes
    hIndependent hMeasurable hUniform
    (selectedSlot passes bytes slot) position bound width H M
    (fun choice => (finiteHM_valid choice.2.2).1)
    (fun choice => (finiteHM_valid choice.2.2).2.1)
    (fun choice => (finiteHM_valid choice.2.2).2.2.1)
    (fun choice => (finiteHM_valid choice.2.2).2.2.2.1)
    (fun choice => (finiteHM_valid choice.2.2).2.2.2.2.1)
    (fun choice => Nat.le_of_lt
      (finiteHM_valid choice.2.2).2.2.2.2.2)
    (selectedSlot_fiber_is_prefix passes bytes slot)
  have hEvent :
      {ω | slotSamplerFault passes bytes slot ω} =
        ⋃ choice : SlotChoice,
          {ω | selectedSlot passes bytes slot ω = some choice} ∩
            {ω | (Cryptopals.Rsa39SourceCursor.sampleLoop
              (bound choice) (width choice)
              (fun byte => bytes byte ω) 256 (position choice)).1 =
                none} := by
    ext ω
    constructor
    · rintro ⟨steps, hSteps, spec, hTag, hNone⟩
      let state := runStateAt passes (fun index => bytes index ω) steps
      let finiteSpec := finiteSpecOfTag passes state slot spec hTag
      let choice : SlotChoice :=
        (⟨steps, hSteps⟩,
          ⟨state.cursor, tagged_cursor_lt passes
            (fun index => bytes index ω) steps hSteps⟩,
          finiteSpec)
      apply Set.mem_iUnion.mpr
      refine ⟨choice, ?_, ?_⟩
      · apply (selectedSlot_eq_some_iff passes bytes slot ω choice).2
        have hFiniteSpec : finiteSpec.toCallSpec = spec :=
          finiteSpecOfTag_eq passes state slot spec hTag
        refine ⟨?_, rfl⟩
        change tagKey passes state =
          some (slot, finiteSpec.toCallSpec)
        rw [hFiniteSpec]
        exact hTag
      · have hFiniteSpec : finiteSpec.toCallSpec = spec :=
          finiteSpecOfTag_eq passes state slot spec hTag
        change (Cryptopals.Rsa39SourceCursor.sampleLoop
          finiteSpec.toCallSpec.bound finiteSpec.toCallSpec.width
          (fun byte => bytes byte ω) 256 state.cursor).1 = none
        rw [hFiniteSpec]
        exact hNone
    · intro hUnion
      obtain ⟨choice, hSelected, hNone⟩ :=
        Set.mem_iUnion.mp hUnion
      have hVisit := (selectedSlot_eq_some_iff passes bytes slot ω
        choice).1 hSelected
      refine ⟨choice.1.val, choice.1.isLt,
        choice.2.2.toCallSpec, hVisit.1, ?_⟩
      change (Cryptopals.Rsa39SourceCursor.sampleLoop
        (bound choice) (width choice)
        (fun byte => bytes byte ω) 256 (position choice)).1 =
          none at hNone
      simpa only [bound, width, position,
        FiniteSpec.toCallSpec, ← hVisit.2] using hNone
  rw [hEvent]
  exact hLaw

/-- The actual source-level bounded-sampler exhaustion event has the
audited `2^34 · 2^-256 = 2^-222` allocation, including all candidate,
witness, and `FromPrimes` recheck calls and their adaptive stopping times. -/
theorem observedSamplerFault_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (passes : Nat → Nat → Bool) (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P) :
    P.real {ω | observedSamplerFault passes bytes ω} ≤
      (1 : ℝ) / 2^222 := by
  let candidate := candidateFault passes bytes
  let recheck := recheckFault passes bytes
  have hCandidate : ∀ round side candidateIndex call,
      P.real {ω | candidate ω round side candidateIndex call} ≤
        (1 : ℝ) / 2^256 := by
    intro round side candidateIndex call
    exact slotSamplerFault_probability P passes bytes
      hIndependent hMeasurable hUniform
      (.inl (round, side, candidateIndex, call))
  have hRecheck : ∀ round side call,
      P.real {ω | recheck ω round side call} ≤
        (1 : ℝ) / 2^256 := by
    intro round side call
    exact slotSamplerFault_probability P passes bytes
      hIndependent hMeasurable hUniform
      (.inr (round, side, call))
  have hCell := indexed_fault_cell_bound P candidate recheck
    hCandidate hRecheck
  have hUnion : P.real (⋃ index : Fin (2^34),
      indexedFault candidate recheck index) ≤
        (2^34 : ℝ) * ((1 : ℝ) / 2^256) := by
    calc
      P.real (⋃ index : Fin (2^34),
          indexedFault candidate recheck index) ≤
          ∑ index : Fin (2^34),
            P.real (indexedFault candidate recheck index) :=
        measureReal_iUnion_fintype_le _
      _ ≤ ∑ _index : Fin (2^34), (1 : ℝ) / 2^256 := by
        apply Finset.sum_le_sum
        intro index _
        exact hCell index
      _ = (2^34 : ℝ) * ((1 : ℝ) / 2^256) := by
        simp
        norm_num
  have hCover := observedSamplerFault_covered passes bytes
  calc
    P.real {ω | observedSamplerFault passes bytes ω} ≤
        P.real (⋃ index : Fin (2^34),
          indexedFault candidate recheck index) :=
      measureReal_mono hCover
    _ ≤ (2^34 : ℝ) * ((1 : ℝ) / 2^256) := hUnion
    _ = (1 : ℝ) / 2^222 := by norm_num

end Cryptopals.Rsa39SlotSelector
