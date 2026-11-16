import Rsa39CursorOsLaw

/-!
An adaptive sampler may never reach a particular RSA call slot. This
optional stopped-offset law bounds the sampler failure on that slot without
requiring the non-visit event to be measurable at an artificial offset zero.
It is a finite disjoint-fiber version of `stopped_next_event_bound`.
-/

namespace Cryptopals.Rsa39PartialStop

open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39CursorTable
open Cryptopals.Rsa39CursorFraction
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39CursorOsLaw
open MeasureTheory ProbabilityTheory

theorem stopped_next_event_bound_optional
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Option Choice)
    (position width : Choice → Nat)
    (bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + width index) → Fin 256))
    (epsilon : ℝ)
    (hEpsilon : 0 ≤ epsilon)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = some index} =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hBadMeas : ∀ index, MeasurableSet (bad index))
    (hBadBound : ∀ index,
      P.real (nextBytes bytes (position index) (width index) ⁻¹'
        bad index) ≤ epsilon) :
    P.real (⋃ index : Choice,
      {ω | selected ω = some index} ∩
        (nextBytes bytes (position index) (width index) ⁻¹'
          bad index)) ≤ epsilon := by
  classical
  let atOffset : Choice → Set Ω :=
    fun index => {ω | selected ω = some index}
  let next : (index : Choice) → Set Ω := fun index =>
    nextBytes bytes (position index) (width index) ⁻¹' bad index
  have hDisjoint : Pairwise (fun i j =>
      Disjoint (atOffset i) (atOffset j)) := by
    intro i j hij
    apply Set.disjoint_left.mpr
    intro ω hi hj
    exact hij (Option.some.inj (hi.symm.trans hj))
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
  have hSum : (∑ index, P.real (atOffset index)) ≤ 1 := by
    have hMeasure := measureReal_iUnion_fintype
      (μ := P) hDisjoint (fun index => hChoiceMeas index)
    rw [← hMeasure]
    have hSubset : (⋃ index, atOffset index) ⊆ Set.univ :=
      Set.subset_univ _
    simpa [measureReal_def] using
      (measureReal_mono hSubset :
        P.real (⋃ index, atOffset index) ≤ P.real Set.univ)
  have hTerm (index : Choice) :
      P.real (atOffset index ∩ next index) ≤
        epsilon * P.real (atOffset index) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefix index
    have hProduct := past_next_event_product P bytes
      hIndependent hMeasurable (position index) (width index)
      pastEvent (bad index) hPastMeas (hBadMeas index)
    rw [← hPastEq] at hProduct
    change P (atOffset index ∩ next index) =
      P (atOffset index) * P (next index) at hProduct
    have hReal : P.real (atOffset index ∩ next index) =
        P.real (atOffset index) * P.real (next index) := by
      simp only [measureReal_def, hProduct, ENNReal.toReal_mul]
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
    _ = epsilon * ∑ index, P.real (atOffset index) := by
      rw [Finset.mul_sum]
    _ ≤ epsilon := by
      calc
        epsilon * ∑ index, P.real (atOffset index) ≤
            epsilon * 1 := mul_le_mul_of_nonneg_left hSum hEpsilon
        _ = epsilon := mul_one _

/-- A source-shaped bounded sampler may be absent entirely. Conditional on
any reached prefix-determined call, 256 independent upper-half rejection
draws have probability at most `2^-256`, without multiplying by the number
of possible bounds, widths, offsets, or execution times. -/
theorem optional_source_loop_abort_probability
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Option Choice)
    (position bound width H M : Choice → Nat)
    (hRaw : ∀ index, 256^(width index) = H index * (2 * M index))
    (hMask : ∀ index, 2^(Nat.size (bound index)) = 2 * M index)
    (hH : ∀ index, 0 < H index) (hM : ∀ index, 0 < M index)
    (hLower : ∀ index, M index ≤ bound index)
    (hUpper : ∀ index, bound index ≤ 2 * M index)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = some index} =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      {ω | selected ω = some index} ∩
        {ω | (sampleLoop (bound index) (width index)
          (fun byte => bytes byte ω) 256 (position index)).1 = none}) ≤
      (1 : ℝ) / 2^256 := by
  let bad (index : Choice) :
      Set (Finset.Ico (position index)
        (position index + 256 * width index) → Fin 256) :=
    {table | sourceRawTableEquiv (position index) (width index)
      table ∈ rawRejectionTable (bound index) (width index)}
  have hBadMeas (index : Choice) : MeasurableSet (bad index) :=
    (Set.toFinite _).measurableSet
  have hBadBound (index : Choice) :
      P.real (nextBytes bytes (position index) (256 * width index) ⁻¹'
        bad index) ≤ (1 : ℝ) / 2^256 := by
    have hFixed := fixed_source_loop_abort_probability P bytes
      hIndependent hUniform (bound index) (width index)
      (H index) (M index) (position index)
      (hRaw index) (hMask index) (hH index) (hM index)
      (hLower index) (hUpper index)
    have hEvent :
        (nextBytes bytes (position index) (256 * width index) ⁻¹'
          bad index) =
          {ω | (sampleLoop (bound index) (width index)
            (fun byte => bytes byte ω) 256 (position index)).1 = none} := by
      ext ω
      exact (sampleLoop_none_iff_raw_rejection_table
        (bound index) (width index) (position index)
        (fun byte => bytes byte ω)).symm
    rw [hEvent]
    exact hFixed
  have hStop := stopped_next_event_bound_optional P bytes
    hIndependent hMeasurable selected position
    (fun index => 256 * width index) bad
    ((1 : ℝ) / 2^256) (by positivity)
    hPrefix hBadMeas hBadBound
  have hEvent (index : Choice) :
      (nextBytes bytes (position index) (256 * width index) ⁻¹'
        bad index) =
        {ω | (sampleLoop (bound index) (width index)
          (fun byte => bytes byte ω) 256 (position index)).1 = none} := by
    ext ω
    exact (sampleLoop_none_iff_raw_rejection_table
      (bound index) (width index) (position index)
      (fun byte => bytes byte ω)).symm
  simpa only [hEvent] using hStop

end Cryptopals.Rsa39PartialStop
