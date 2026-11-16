import Mathlib.Probability.Independence.Basic
import Mathlib.Probability.HasLaw
import Mathlib.Probability.UniformOn
import Mathlib.Data.Finset.Interval
import Mathlib.MeasureTheory.Measure.Real

/-!
The OS entropy contract is a sequence of independent uniform bytes. The
prefix consumed before a sampler call is disjoint from the next fixed block,
even when the call starts at a later byte offset. This file proves the
fixed-offset independence step used in the adaptive stopping-time bridge.
-/

namespace Cryptopals.Rsa39FreshOffset

open MeasureTheory ProbabilityTheory

def pastBytes {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (offset : Nat) :
    Ω → (Finset.range offset → Fin 256) :=
  fun ω index => bytes index.val ω

def nextBytes {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (offset width : Nat) :
    Ω → (Finset.Ico offset (offset + width) → Fin 256) :=
  fun ω index => bytes index.val ω

/-- Any event determined by bytes before `offset` is independent of an
event determined by the next `width` bytes under an IID byte law. -/
theorem past_next_independent
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω)
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (offset width : Nat) :
    IndepFun (pastBytes bytes offset)
      (nextBytes bytes offset width) P := by
  have hDisjoint : Disjoint (Finset.range offset)
      (Finset.Ico offset (offset + width)) := by
    apply Finset.disjoint_left.mpr
    intro index hPast hNext
    have hPast' := Finset.mem_range.mp hPast
    have hNext' := (Finset.mem_Ico.mp hNext).1
    omega
  exact hIndependent.indepFun_finset
    (Finset.range offset) (Finset.Ico offset (offset + width))
    hDisjoint hMeasurable

theorem past_next_event_product
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω)
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (offset width : Nat)
    (pastEvent : Set (Finset.range offset → Fin 256))
    (nextEvent : Set (Finset.Ico offset (offset + width) → Fin 256))
    (hPast : MeasurableSet pastEvent)
    (hNext : MeasurableSet nextEvent) :
    P ((pastBytes bytes offset ⁻¹' pastEvent) ∩
        (nextBytes bytes offset width ⁻¹' nextEvent)) =
      P (pastBytes bytes offset ⁻¹' pastEvent) *
        P (nextBytes bytes offset width ⁻¹' nextEvent) :=
  (past_next_independent P bytes hIndependent hMeasurable
    offset width).measure_inter_preimage_eq_mul
      pastEvent nextEvent hPast hNext

/-- Every deterministic future byte block is a uniform finite table when
the underlying OS byte coordinates are independent and individually
uniform. -/
theorem fixed_next_uniform
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (offset width : Nat) :
    HasLaw (nextBytes bytes offset width)
      (uniformOn (Set.univ : Set
        (Finset.Ico offset (offset + width) → Fin 256))) P := by
  let indices := Finset.Ico offset (offset + width)
  have hRestricted : iIndepFun
      (fun index : indices => bytes index.val) P :=
    hIndependent.precomp Subtype.coe_injective
  have hProduct : HasLaw (nextBytes bytes offset width)
      (Measure.pi (fun _ : indices =>
        uniformOn (Set.univ : Set (Fin 256)))) P :=
    hRestricted.hasLaw_pi (fun index => hUniform index.val)
  have hPi : uniformOn (Set.univ : Set (indices → Fin 256)) =
      Measure.pi (fun _ : indices =>
        uniformOn (Set.univ : Set (Fin 256))) := by
    simpa using (uniformOn_pi
      (f := fun _ : indices => (Set.univ : Set (Fin 256))))
  rw [hPi]
  exact hProduct

/-- A bounded stopping offset does not bias the next block. Each realized
offset is determined by the bytes already consumed, so independence applies
on each offset fiber; finite mixing preserves the same error bound. This
allows the block width and bad event to vary with the realized offset. -/
theorem stopped_next_event_bound
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Choice) (position width : Choice → Nat)
    (bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + width index) → Fin 256))
    (epsilon : ℝ)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = index} =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hBadMeas : ∀ index, MeasurableSet (bad index))
    (hBadBound : ∀ index,
      P.real (nextBytes bytes (position index) (width index) ⁻¹'
        bad index) ≤
        epsilon) :
    P.real (⋃ index : Choice,
      {ω | selected ω = index} ∩
        (nextBytes bytes (position index) (width index) ⁻¹' bad index)) ≤
      epsilon := by
  classical
  let atOffset : Choice → Set Ω := fun index => {ω | selected ω = index}
  let next : (index : Choice) → Set Ω := fun index =>
    nextBytes bytes (position index) (width index) ⁻¹' bad index
  have hDisjoint : Pairwise (fun i j => Disjoint (atOffset i) (atOffset j)) := by
    intro i j hij
    apply Set.disjoint_left.mpr
    intro ω hi hj
    exact hij (hi.symm.trans hj)
  have hCover : (⋃ index, atOffset index) = Set.univ := by
    ext ω
    simp [atOffset]
  have hChoiceMeas (index : Choice) :
      MeasurableSet (atOffset index) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefix index
    rw [show atOffset index =
      pastBytes bytes (position index) ⁻¹' pastEvent from hPastEq]
    have hPastBytes : Measurable (pastBytes bytes (position index)) := by
      apply measurable_pi_iff.mpr
      intro byteIndex
      exact hMeasurable byteIndex.val
    exact hPastBytes hPastMeas
  have hSum : (∑ index, P.real (atOffset index)) = 1 := by
    have hMeasure := measureReal_iUnion_fintype
      (μ := P) hDisjoint (fun index => hChoiceMeas index)
    rw [hCover] at hMeasure
    simpa [measureReal_def] using hMeasure.symm
  have hTerm (index : Choice) :
      P.real (atOffset index ∩ next index) ≤
        epsilon * P.real (atOffset index) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefix index
    have hProduct := past_next_event_product P bytes
      hIndependent hMeasurable (position index) (width index)
      pastEvent (bad index) hPastMeas (hBadMeas index)
    rw [← hPastEq] at hProduct
    have hProduct' : P (atOffset index ∩ next index) =
        P (atOffset index) * P (next index) := hProduct
    have hReal : P.real (atOffset index ∩ next index) =
        P.real (atOffset index) * P.real (next index) := by
      simp only [measureReal_def, hProduct', ENNReal.toReal_mul]
    calc
      P.real (atOffset index ∩ next index) =
          P.real (atOffset index) * P.real (next index) := hReal
      _ ≤ P.real (atOffset index) * epsilon :=
        mul_le_mul_of_nonneg_left (hBadBound index) measureReal_nonneg
      _ = epsilon * P.real (atOffset index) := by ring
  calc
    P.real (⋃ index, atOffset index ∩ next index) ≤
        ∑ index, P.real (atOffset index ∩ next index) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ index, epsilon * P.real (atOffset index) :=
      Finset.sum_le_sum (fun index _ => hTerm index)
    _ = epsilon := by rw [← Finset.mul_sum, hSum, mul_one]

/-- The stopped-offset bound with only an IID uniform-byte hypothesis and
a fixed-table event bound. The remaining source bridge must show that each
sampler's actual offset is a prefix-determined stop and that its 256 raw
words are the corresponding next-byte table. -/
theorem stopped_uniform_next_event_bound
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice) (position width : Choice → Nat)
    (bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + width index) → Fin 256))
    (epsilon : ℝ)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = index} =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hBadMeas : ∀ index, MeasurableSet (bad index))
    (hUniformBad : ∀ index,
      (uniformOn (Set.univ : Set
        (Finset.Ico (position index)
          (position index + width index) → Fin 256))).real
          (bad index) ≤ epsilon) :
    P.real (⋃ index : Choice,
      {ω | selected ω = index} ∩
        (nextBytes bytes (position index) (width index) ⁻¹' bad index)) ≤
      epsilon := by
  apply stopped_next_event_bound P bytes hIndependent hMeasurable
    selected position width bad epsilon hPrefix hBadMeas
  intro index
  have hLaw := fixed_next_uniform P bytes hIndependent hUniform
    (position index) (width index)
  have hTransfer :
      P (nextBytes bytes (position index) (width index) ⁻¹' bad index) =
        uniformOn (Set.univ : Set
          (Finset.Ico (position index)
            (position index + width index) → Fin 256))
          (bad index) := by
    exact hLaw.measure_eq
      (p := fun table => table ∈ bad index) (hBadMeas index)
  rw [measureReal_def, hTransfer]
  exact hUniformBad index

end Cryptopals.Rsa39FreshOffset
