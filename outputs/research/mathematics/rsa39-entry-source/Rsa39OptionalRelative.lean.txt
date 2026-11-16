import Rsa39StoppedRelative

/-!
Relative stopped-offset law for a source call that might never be reached.
The `none` selector is excluded from the finite fiber sum. This matters for
screened-out RSA candidates and witnesses following an earlier rejection.
-/

namespace Cryptopals.Rsa39OptionalRelative

open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem stopped_optional_next_event_bound_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Option Choice)
    (position width : Choice → Nat)
    (current : Set Ω)
    (bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + width index) → Fin 256))
    (epsilon : ℝ) (hEpsilon : 0 ≤ epsilon)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hBadMeas : ∀ index, MeasurableSet (bad index))
    (hBadBound : ∀ index,
      P.real (nextBytes bytes (position index) (width index) ⁻¹'
        bad index) ≤ epsilon) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = some index} ∩ current) ∩
        (nextBytes bytes (position index) (width index) ⁻¹'
          bad index)) ≤ epsilon * P.real current := by
  classical
  let fiber : Choice → Set Ω := fun index =>
    {ω | selected ω = some index} ∩ current
  let next : (index : Choice) → Set Ω := fun index =>
    nextBytes bytes (position index) (width index) ⁻¹' bad index
  have hDisjoint : Pairwise (fun i j => Disjoint (fiber i) (fiber j)) := by
    intro i j hij
    apply Set.disjoint_left.mpr
    intro ω hi hj
    exact hij (Option.some.inj (hi.1.symm.trans hj.1))
  have hFiberMeas (index : Choice) : MeasurableSet (fiber index) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefixCurrent index
    rw [show fiber index =
      pastBytes bytes (position index) ⁻¹' pastEvent from hPastEq]
    have hPastBytes : Measurable (pastBytes bytes (position index)) := by
      apply measurable_pi_iff.mpr
      intro byteIndex
      exact hMeasurable byteIndex.val
    exact hPastBytes hPastMeas
  have hSum : (∑ index, P.real (fiber index)) ≤ P.real current := by
    have hMeasure := measureReal_iUnion_fintype
      (μ := P) hDisjoint hFiberMeas
    rw [← hMeasure]
    have hFinite : P current ≠ ⊤ := measure_ne_top P current
    apply measureReal_mono (h₂ := hFinite)
    intro ω hMember
    obtain ⟨index, hFiber⟩ := Set.mem_iUnion.mp hMember
    exact hFiber.2
  have hTerm (index : Choice) :
      P.real (fiber index ∩ next index) ≤
        epsilon * P.real (fiber index) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefixCurrent index
    have hProduct := past_next_event_product P bytes
      hIndependent hMeasurable (position index) (width index)
      pastEvent (bad index) hPastMeas (hBadMeas index)
    rw [← hPastEq] at hProduct
    change P (fiber index ∩ next index) =
      P (fiber index) * P (next index) at hProduct
    have hReal : P.real (fiber index ∩ next index) =
        P.real (fiber index) * P.real (next index) := by
      simp only [measureReal_def, hProduct, ENNReal.toReal_mul]
    calc
      P.real (fiber index ∩ next index) =
          P.real (fiber index) * P.real (next index) := hReal
      _ ≤ P.real (fiber index) * epsilon :=
        mul_le_mul_of_nonneg_left (hBadBound index) measureReal_nonneg
      _ = epsilon * P.real (fiber index) := by ring
  calc
    P.real (⋃ index, fiber index ∩ next index) ≤
        ∑ index, P.real (fiber index ∩ next index) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ index, epsilon * P.real (fiber index) :=
      Finset.sum_le_sum (fun index _ => hTerm index)
    _ = epsilon * ∑ index, P.real (fiber index) := by
      rw [Finset.mul_sum]
    _ ≤ epsilon * P.real current :=
      mul_le_mul_of_nonneg_left hSum hEpsilon

theorem stopped_optional_uniform_next_event_bound_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Option Choice)
    (position width : Choice → Nat)
    (current : Set Ω)
    (bad : (index : Choice) →
      Set (Finset.Ico (position index)
        (position index + width index) → Fin 256))
    (epsilon : ℝ) (hEpsilon : 0 ≤ epsilon)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent)
    (hBadMeas : ∀ index, MeasurableSet (bad index))
    (hUniformBad : ∀ index,
      (uniformOn (Set.univ : Set
        (Finset.Ico (position index)
          (position index + width index) → Fin 256))).real
          (bad index) ≤ epsilon) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = some index} ∩ current) ∩
        (nextBytes bytes (position index) (width index) ⁻¹'
          bad index)) ≤ epsilon * P.real current := by
  apply stopped_optional_next_event_bound_on P bytes
    hIndependent hMeasurable selected position width current bad epsilon
    hEpsilon hPrefixCurrent hBadMeas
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

end Cryptopals.Rsa39OptionalRelative
