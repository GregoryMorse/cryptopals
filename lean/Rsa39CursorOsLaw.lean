import Rsa39CursorFraction
import Rsa39SourceRawLaw

/-!
The source-shaped sequential sampler's 256-attempt abort probability,
derived from IID OS bytes. The adaptive theorem requires the call's chosen
offset and bound to be determined by bytes already consumed.
-/

namespace Cryptopals.Rsa39CursorOsLaw

open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39CursorTable
open Cryptopals.Rsa39CursorFraction
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39SourceRawLaw
open MeasureTheory ProbabilityTheory

theorem fixed_source_loop_abort_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M offset : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hH : 0 < H) (hM : 0 < M)
    (hLower : M ≤ bound) (hUpper : bound ≤ 2 * M) :
    P.real {ω | (sampleLoop bound width (fun index => bytes index ω)
      256 offset).1 = none} ≤ (1 : ℝ) / 2^256 := by
  have hEvent :
      {ω | (sampleLoop bound width (fun index => bytes index ω)
        256 offset).1 = none} =
        {ω | sourceRawTableEquiv offset width
          (fun index => bytes index.val ω) ∈
            rawRejectionTable bound width} := by
    ext ω
    exact sampleLoop_none_iff_raw_rejection_table
      bound width offset (fun index => bytes index ω)
  rw [hEvent, measureReal_def]
  change (P {ω | sourceRawTableEquiv offset width
    (nextBytes bytes offset (256 * width) ω) ∈
      rawRejectionTable bound width}).toReal ≤ _
  rw [fixed_source_raw_table_event P bytes hIndependent hUniform
    offset width (rawRejectionTable bound width)]
  exact uniform_raw_rejection_probability bound width H M
    hRaw hMask hH hM hLower hUpper

/-- A finite adaptive choice of a sampler call retains the `2^-256` abort
bound when its offset and parameters are fixed by bytes before that offset.
The source-level obligation is to supply `hPrefix` for every actual call. -/
theorem stopped_source_loop_abort_probability
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice)
    (position bound width H M : Choice → Nat)
    (hRaw : ∀ index, 256^(width index) = H index * (2 * M index))
    (hMask : ∀ index, 2^(Nat.size (bound index)) = 2 * M index)
    (hH : ∀ index, 0 < H index) (hM : ∀ index, 0 < M index)
    (hLower : ∀ index, M index ≤ bound index)
    (hUpper : ∀ index, bound index ≤ 2 * M index)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = index} =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      {ω | selected ω = index} ∩
        {ω | (sampleLoop (bound index) (width index)
          (fun byte => bytes byte ω) 256 (position index)).1 = none}) ≤
      (1 : ℝ) / 2^256 := by
  have hTable := stopped_source_raw_table_event_bound
    P bytes hIndependent hMeasurable hUniform
    selected position width
    (fun index => rawRejectionTable (bound index) (width index))
    ((1 : ℝ) / 2^256) hPrefix
    (by
      intro index
      exact uniform_raw_rejection_probability
        (bound index) (width index) (H index) (M index)
        (hRaw index) (hMask index) (hH index) (hM index)
        (hLower index) (hUpper index))
  have hEvent (index : Choice) :
      {ω | (sampleLoop (bound index) (width index)
        (fun byte => bytes byte ω) 256 (position index)).1 = none} =
        {ω | sourceRawTableEquiv (position index) (width index)
          (nextBytes bytes (position index) (256 * width index) ω) ∈
            rawRejectionTable (bound index) (width index)} := by
    ext ω
    exact sampleLoop_none_iff_raw_rejection_table
      (bound index) (width index) (position index)
      (fun byte => bytes byte ω)
  simp_rw [hEvent]
  exact hTable

end Cryptopals.Rsa39CursorOsLaw
