import Fault66StateRestrictedPrefix
import Fault66MeasuredPrefixBridge
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Within one observed prior state, a counted finite-source good event
supplies the successful-child mass needed by the adaptive stage theorem. -/
namespace Cryptopals.Fault66StateRestrictedGoodMass

open MeasureTheory
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66StateRestrictedPrefix
open scoped ENNReal

theorem state_good_prefix_mass
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (state : Set Ω) (stateMeasurable : MeasurableSet state)
    (trace : Ω → List Nat) (history : List Nat)
    {n : Nat} (successful : Fin n → Bool)
    (measurable : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val]))) :
    P.real (state ∩ goodPrefix trace history successful) =
      ∑ choice : Fin n,
        if successful choice then 0 else
          P.real (statePrefix state trace
            (history ++ [choice.val])) := by
  classical
  let child : Fin n → Set Ω := fun choice =>
    if successful choice then ∅ else
      statePrefix state trace (history ++ [choice.val])
  have eventEq : state ∩ goodPrefix trace history successful =
      ⋃ choice, child choice := by
    ext run
    constructor
    · rintro ⟨inState, inGood⟩
      obtain ⟨choice, inChoice⟩ := Set.mem_iUnion.mp inGood
      refine Set.mem_iUnion.mpr ⟨choice, ?_⟩
      by_cases good : successful choice = true
      · simp [good] at inChoice
      · have inPrefix : run ∈ prefixEvent trace
            (history ++ [choice.val]) := by
          simpa [good] using inChoice
        simpa [child, good, statePrefix] using ⟨inState, inPrefix⟩
    · intro inUnion
      obtain ⟨choice, inChoice⟩ := Set.mem_iUnion.mp inUnion
      by_cases good : successful choice = true
      · simp [child, good] at inChoice
      · have pair : run ∈ statePrefix state trace
            (history ++ [choice.val]) := by
          simpa [child, good] using inChoice
        refine ⟨pair.1, Set.mem_iUnion.mpr ⟨choice, ?_⟩⟩
        simpa [good] using pair.2
  have pairwise : Pairwise (fun first second : Fin n =>
      Disjoint (child first) (child second)) := by
    intro first second different
    by_cases firstGood : successful first = true
    · simp [child, firstGood]
    by_cases secondGood : successful second = true
    · simp [child, secondGood]
    apply Set.disjoint_left.mpr
    intro run inFirst inSecond
    have firstPair : run ∈ statePrefix state trace
        (history ++ [first.val]) := by
      simpa [child, firstGood] using inFirst
    have firstPrefix : run ∈ prefixEvent trace
        (history ++ [first.val]) := by
      exact firstPair.2
    have secondPair : run ∈ statePrefix state trace
        (history ++ [second.val]) := by
      simpa [child, secondGood] using inSecond
    have secondPrefix : run ∈ prefixEvent trace
        (history ++ [second.val]) := by
      exact secondPair.2
    exact (Set.disjoint_left.mp
      (child_prefix_disjoint trace history n different))
        firstPrefix secondPrefix
  have measurableChild : ∀ choice : Fin n,
      MeasurableSet (child choice) := by
    intro choice
    by_cases good : successful choice = true
    · simp [child, good]
    · simpa [child, good, statePrefix] using
        stateMeasurable.inter (measurable choice)
  have finiteChild : ∀ choice : Fin n, P (child choice) ≠ ∞ := by
    intro choice
    finiteness
  calc
    P.real (state ∩ goodPrefix trace history successful) =
        P.real (⋃ choice, child choice) := congrArg P.real eventEq
    _ = ∑ choice, P.real (child choice) :=
      measureReal_iUnion_fintype pairwise measurableChild finiteChild
    _ = ∑ choice : Fin n,
          if successful choice then 0 else
            P.real (statePrefix state trace
              (history ++ [choice.val])) := by
      apply Finset.sum_congr rfl
      intro choice _
      by_cases good : successful choice = true <;> simp [child, good]

theorem state_counted_good_implies_total
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsFiniteMeasure P]
    (state : Set Ω) (stateMeasurable : MeasurableSet state)
    (trace : Ω → List Nat) (history : List Nat)
    {n : Nat} (successful : Fin n → Bool)
    (measurable : ∀ choice : Fin n,
      MeasurableSet (prefixEvent trace (history ++ [choice.val])))
    (countedGood : Set Ω)
    (goodToChild : countedGood ⊆
      state ∩ goodPrefix trace history successful)
    (total goodCount : Nat) (totalPositive : 0 < total)
    (countBound : total ≤ 4097 * goodCount)
    (sourceLaw : P.real countedGood =
      P.real (statePrefix state trace history) *
        ((goodCount : ℝ) / total)) :
    P.real (statePrefix state trace history) / 4097 ≤
      ∑ choice : Fin n,
        if successful choice then 0 else
          P.real (statePrefix state trace
            (history ++ [choice.val])) := by
  have totalReal : (0 : ℝ) < total := by exact_mod_cast totalPositive
  have countReal : (total : ℝ) ≤ 4097 * goodCount := by
    exact_mod_cast countBound
  have fraction : (1 : ℝ) / 4097 ≤ (goodCount : ℝ) / total := by
    apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097) totalReal).2
    nlinarith
  have scaled := mul_le_mul_of_nonneg_left fraction
    (measureReal_nonneg : 0 ≤ P.real (statePrefix state trace history))
  calc
    P.real (statePrefix state trace history) / 4097 =
        P.real (statePrefix state trace history) * ((1 : ℝ) / 4097) := by ring
    _ ≤ P.real (statePrefix state trace history) *
        ((goodCount : ℝ) / total) := scaled
    _ = P.real countedGood := sourceLaw.symm
    _ ≤ P.real (state ∩ goodPrefix trace history successful) :=
      measureReal_mono goodToChild
    _ = ∑ choice : Fin n,
          if successful choice then 0 else
            P.real (statePrefix state trace
              (history ++ [choice.val])) :=
      state_good_prefix_mass P state stateMeasurable trace history
        successful measurable

end Cryptopals.Fault66StateRestrictedGoodMass
