import Rsa39OptionalRelative

/-!
Exact stopped-offset ratios. Two future events with the same fixed ratio
retain that ratio after optional, prefix-determined source selection and
conditioning. Non-visits contribute zero on both sides.
-/

namespace Cryptopals.Rsa39OptionalRatio

open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem optional_fiber_measurable
    {Ω Choice : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (index : Choice)
    (hPrefix : ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent) :
    MeasurableSet ({ω | selected ω = some index} ∩ current) := by
  obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefix
  rw [hPastEq]
  have hPastBytes : Measurable (pastBytes bytes (position index)) := by
    apply measurable_pi_iff.mpr
    intro byteIndex; exact hMeasurable byteIndex.val
  exact hPastMeas.preimage hPastBytes

theorem optional_next_event_measurable
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Option Choice) (position width : Choice → Nat) (current : Set Ω)
    (event : (index : Choice) → Set (Finset.Ico (position index) (position index + width index) → Fin 256))
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent)
    (hEvent : ∀ index, MeasurableSet (event index)) :
    MeasurableSet (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      (nextBytes bytes (position index) (width index) ⁻¹' event index)) := by
  apply MeasurableSet.iUnion
  intro index
  have hFuture : Measurable (nextBytes bytes (position index) (width index)) := by
    apply measurable_pi_iff.mpr
    intro byteIndex; exact hMeasurable byteIndex.val
  exact (optional_fiber_measurable bytes hMeasurable selected position current index (hPrefix index)).inter
    ((hEvent index).preimage hFuture)

theorem stopped_optional_next_event_ratio_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (selected : Ω → Option Choice) (position width : Choice → Nat) (current : Set Ω)
    (first second : (index : Choice) →
      Set (Finset.Ico (position index) (position index + width index) → Fin 256))
    (a b : ℝ)
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent)
    (hFirst : ∀ index, MeasurableSet (first index))
    (hSecond : ∀ index, MeasurableSet (second index))
    (hRatio : ∀ index,
      b * P.real (nextBytes bytes (position index) (width index) ⁻¹' first index) =
        a * P.real (nextBytes bytes (position index) (width index) ⁻¹' second index)) :
    b * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      (nextBytes bytes (position index) (width index) ⁻¹' first index)) =
    a * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      (nextBytes bytes (position index) (width index) ⁻¹' second index)) := by
  classical
  let fiber (index : Choice) : Set Ω := {ω | selected ω = some index} ∩ current
  let next (event : (index : Choice) →
      Set (Finset.Ico (position index) (position index + width index) → Fin 256)) (index : Choice) :=
    nextBytes bytes (position index) (width index) ⁻¹' event index
  have hDisjoint (event : Choice → Set Ω) :
      Pairwise (fun i j => Disjoint (fiber i ∩ event i) (fiber j ∩ event j)) := by
    intro i j hij
    apply Set.disjoint_left.mpr
    intro ω hi hj
    exact hij (Option.some.inj (hi.1.1.symm.trans hj.1.1))
  have hTermMeas (event : (index : Choice) →
      Set (Finset.Ico (position index) (position index + width index) → Fin 256))
      (hEvent : ∀ index, MeasurableSet (event index)) (index : Choice) :
      MeasurableSet (fiber index ∩ next event index) := by
    have hFuture : Measurable (nextBytes bytes (position index) (width index)) := by
      apply measurable_pi_iff.mpr
      intro byteIndex; exact hMeasurable byteIndex.val
    exact (optional_fiber_measurable bytes hMeasurable selected position current index (hPrefix index)).inter
      ((hEvent index).preimage hFuture)
  have hProduct (index : Choice)
      (event : Set (Finset.Ico (position index) (position index + width index) → Fin 256))
      (hEvent : MeasurableSet event) :
      P.real (fiber index ∩ nextBytes bytes (position index) (width index) ⁻¹' event) =
        P.real (fiber index) * P.real (nextBytes bytes (position index) (width index) ⁻¹' event) := by
    obtain ⟨pastEvent, hPastMeas, hPastEq⟩ := hPrefix index
    have hMul := past_next_event_product P bytes hIndependent hMeasurable
      (position index) (width index) pastEvent event hPastMeas hEvent
    rw [← hPastEq] at hMul
    change P (fiber index ∩ nextBytes bytes (position index) (width index) ⁻¹' event) =
      P (fiber index) * P (nextBytes bytes (position index) (width index) ⁻¹' event) at hMul
    simp only [measureReal_def, hMul, ENNReal.toReal_mul]
  have hScaled (index : Choice) :
      b * P.real (fiber index ∩ next first index) = a * P.real (fiber index ∩ next second index) := by
    rw [hProduct index (first index) (hFirst index), hProduct index (second index) (hSecond index)]
    calc
      b * (P.real (fiber index) * _) = P.real (fiber index) *
          (b * P.real (next first index)) := by ring
      _ = P.real (fiber index) * (a * P.real (next second index)) := by rw [hRatio index]
      _ = a * (P.real (fiber index) * _) := by ring
  change b * P.real (⋃ index, fiber index ∩ next first index) =
    a * P.real (⋃ index, fiber index ∩ next second index)
  rw [measureReal_iUnion_fintype (hDisjoint (next first)) (hTermMeas first hFirst),
    measureReal_iUnion_fintype (hDisjoint (next second)) (hTermMeas second hSecond),
    Finset.mul_sum, Finset.mul_sum]
  exact Finset.sum_congr rfl (fun index _ => hScaled index)

end Cryptopals.Rsa39OptionalRatio
