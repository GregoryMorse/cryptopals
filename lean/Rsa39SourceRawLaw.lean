import Rsa39FreshOffset
import Rsa39SourceRawTable

/-!
Transfer an IID uniform OS-byte assumption through the exact consecutive
byte-chunk and manual big-endian equivalence. The theorem concerns a fixed
sampler call; a source execution trace must still establish where and with
which bound each adaptive call begins.
-/

namespace Cryptopals.Rsa39SourceRawLaw

open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39SourceRawTable
open MeasureTheory ProbabilityTheory

theorem fixed_source_raw_table_event
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (offset width : Nat)
    (event : Finset (Fin 256 → Fin (256^width))) :
    P {ω | sourceRawTableEquiv offset width
      (nextBytes bytes offset (256 * width) ω) ∈ event} =
    uniformOn (Set.univ : Set (Fin 256 → Fin (256^width)))
      (event : Set _) := by
  have hLaw := fixed_next_uniform P bytes hIndependent hUniform
    offset (256 * width)
  have hMeas : MeasurableSet
      {table : Finset.Ico offset (offset + 256 * width) → Fin 256 |
        sourceRawTableEquiv offset width table ∈ event} :=
    (Set.toFinite _).measurableSet
  have hTransfer := hLaw.measure_eq
    (p := fun table => sourceRawTableEquiv offset width table ∈ event)
    hMeas
  rw [hTransfer]
  exact uniform_source_raw_table_event offset width event

/-- An adaptive choice of offset and width preserves any uniform-table
event bound when each choice is determined by the already consumed prefix. -/
theorem stopped_source_raw_table_event_bound
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice) (position width : Choice → Nat)
    (event : (index : Choice) →
      Finset (Fin 256 → Fin (256^(width index))))
    (epsilon : ℝ)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = index} =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hUniformBad : ∀ index,
      (uniformOn (Set.univ : Set
        (Fin 256 → Fin (256^(width index))))).real
          (event index : Set _) ≤ epsilon) :
    P.real (⋃ index : Choice,
      {ω | selected ω = index} ∩
        {ω | sourceRawTableEquiv (position index) (width index)
          (nextBytes bytes (position index)
            (256 * width index) ω) ∈ event index}) ≤ epsilon := by
  let bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + 256 * width index) → Fin 256) :=
    fun index => {table |
      sourceRawTableEquiv (position index) (width index) table ∈ event index}
  have hBadMeas : ∀ index, MeasurableSet (bad index) := by
    intro index
    exact (Set.toFinite _).measurableSet
  have hBound : ∀ index,
      (uniformOn (Set.univ : Set
        (Finset.Ico (position index)
          (position index + 256 * width index) → Fin 256))).real
          (bad index) ≤ epsilon := by
    intro index
    change (uniformOn Set.univ).real
      {table | sourceRawTableEquiv (position index) (width index)
        table ∈ event index} ≤ epsilon
    rw [measureReal_def,
      uniform_source_raw_table_event (position index)
        (width index) (event index)]
    exact hUniformBad index
  exact stopped_uniform_next_event_bound P bytes hIndependent
    hMeasurable hUniform selected position (fun index => 256 * width index)
    bad epsilon hPrefix hBadMeas hBound

end Cryptopals.Rsa39SourceRawLaw
