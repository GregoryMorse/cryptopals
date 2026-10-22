import Rsa39CursorOutputLaw
import Rsa39MillerRabinHost
import Rsa39KeyController

/-!
The default 1024-bit prime controller consumes a 128-byte bounded OS sample
at each Miller--Rabin witness step. This module specializes the finite raw
space/mask facts to that actual call and identifies its accepting controller
transition with the event bounded by the source byte-cursor law.
-/

namespace Cryptopals.Rsa39SourceWitnessStep

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39GeneralSampler
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39CursorOutputLaw
open Cryptopals.Rsa39KeyController
open MeasureTheory ProbabilityTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

/-- Both possible mask widths of the actual witness bound have a compatible
128-byte raw space. The selected branch depends on the candidate word. -/
theorem source_witness_parameters (word : Nat) :
    ∃ H M : Nat,
      256^128 = H * (2 * M) ∧
      2^(Nat.size (candidateWord word - 3)) = 2 * M ∧
      0 < H ∧ 0 < M ∧
      candidateWord word - 3 ≤ 2 * M ∧
      0 < candidateWord word - 3 := by
  obtain ⟨M, hPower, hLower, hUpper⟩ := witness_spec_upper_half word
  have hPositive : 0 < candidateWord word - 3 := by
    have hLarge := Cryptopals.Rsa39MillerRabinHost.candidateWord_at_least_five word
    omega
  change M = 2^1022 ∨ M = 2^1023 at hPower
  change M ≤ candidateWord word - 3 at hLower
  change candidateWord word - 3 < 2 * M at hUpper
  rcases hPower with rfl | rfl
  · refine ⟨2, 2^1022, witness_raw_space_lower,
      mask_eq_of_half 1022 (candidateWord word - 3) hLower hUpper,
      by decide, by positivity, by omega, hPositive⟩
  · refine ⟨1, 2^1023, witness_raw_space_upper,
      mask_eq_of_half 1023 (candidateWord word - 3) hLower hUpper,
      by decide, by positivity, by omega, hPositive⟩

/-- A finite witness call carries one of the two proved mask factorizations;
the controller may select the candidate word from past entropy. -/
noncomputable def sourceWitnessHM (word : Nat) : Nat × Nat :=
  Classical.choose (show ∃ pair : Nat × Nat,
      256^128 = pair.1 * (2 * pair.2) ∧
      2^(Nat.size (candidateWord word - 3)) = 2 * pair.2 ∧
      0 < pair.1 ∧ 0 < pair.2 ∧
      candidateWord word - 3 ≤ 2 * pair.2 ∧
      0 < candidateWord word - 3 by
    obtain ⟨H, M, hRaw, hMask, hH, hM, hBound, hPositive⟩ :=
      source_witness_parameters word
    exact ⟨(H, M), hRaw, hMask, hH, hM, hBound, hPositive⟩)

theorem sourceWitnessHM_valid (word : Nat) :
    256^128 = (sourceWitnessHM word).1 *
      (2 * (sourceWitnessHM word).2) ∧
    2^(Nat.size (candidateWord word - 3)) =
      2 * (sourceWitnessHM word).2 ∧
    0 < (sourceWitnessHM word).1 ∧
    0 < (sourceWitnessHM word).2 ∧
    candidateWord word - 3 ≤ 2 * (sourceWitnessHM word).2 ∧
    0 < candidateWord word - 3 := by
  exact Classical.choose_spec (show ∃ pair : Nat × Nat,
      256^128 = pair.1 * (2 * pair.2) ∧
      2^(Nat.size (candidateWord word - 3)) = 2 * pair.2 ∧
      0 < pair.1 ∧ 0 < pair.2 ∧
      candidateWord word - 3 ≤ 2 * pair.2 ∧
      0 < candidateWord word - 3 by
    obtain ⟨H, M, hRaw, hMask, hH, hM, hBound, hPositive⟩ :=
      source_witness_parameters word
    exact ⟨(H, M), hRaw, hMask, hH, hM, hBound, hPositive⟩)

/-- The controller's successful witness transition is exactly a successful
bounded sample whose Miller--Rabin report passes. This covers both the
continuation steps and the eightieth, `.found` step. -/
theorem witness_step_success_iff
    (trial word passed cursor : Nat) (bytes : Nat → Fin 256) :
    primePhaseStep witnessPass (.witness trial word passed)
      (sampleLoop (candidateWord word - 3) 128 bytes 256 cursor).1 =
        (if passed + 1 = 80 then .found word
         else .witness trial word (passed + 1)) ↔
      ∃ value,
        (sampleLoop (candidateWord word - 3) 128 bytes 256 cursor).1 =
          some value ∧
        witnessPass (candidateWord word) (2 + value) = true := by
  cases hSample : (sampleLoop (candidateWord word - 3) 128 bytes 256 cursor).1 with
  | none =>
      simp [primePhaseStep]
      split_ifs <;> simp
  | some value =>
      by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
      · simp [primePhaseStep, witnessAccepted, hPass]
      · have hFalse : witnessPass (candidateWord word) (2 + value) = false :=
          Bool.eq_false_iff.mpr hPass
        simp [primePhaseStep, witnessAccepted, hFalse]
        split_ifs <;> simp

/-- For a fixed candidate and cursor, an actual controller witness-success
step has probability at most one quarter under the published strong-liar
count and IID uniform OS bytes. Sampler aborts are excluded from this
success event and receive their separate source-level bound. -/
theorem fixed_source_witness_step_success_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (trial word passed cursor : Nat)
    (hQuarter : 4 * (passingSamples (candidateWord word)).card ≤
      candidateWord word - 3) :
    P.real {ω |
      primePhaseStep witnessPass (.witness trial word passed)
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 cursor).1 =
            (if passed + 1 = 80 then .found word
             else .witness trial word (passed + 1))} ≤
      (1 : ℝ) / 4 := by
  obtain ⟨H, M, hRaw, hMask, hH, hM, hBound, hPositive⟩ :=
    source_witness_parameters word
  have hEvent :
      {ω |
        primePhaseStep witnessPass (.witness trial word passed)
          (sampleLoop (candidateWord word - 3) 128
            (fun index => bytes index ω) 256 cursor).1 =
              (if passed + 1 = 80 then .found word
               else .witness trial word (passed + 1))} =
      {ω | ∃ value,
        (sampleLoop (candidateWord word - 3) 128
          (fun index => bytes index ω) 256 cursor).1 = some value ∧
        witnessPass (candidateWord word) (2 + value) = true} := by
    ext ω
    exact witness_step_success_iff trial word passed cursor
      (fun index => bytes index ω)
  rw [hEvent]
  exact fixed_source_one_witness_pass_probability
    P bytes hIndependent hUniform (candidateWord word) 128 H M cursor
    hRaw hMask hH hM hBound hPositive hQuarter

/-- The same source phase transition remains quarter-bounded when the
candidate word and cursor are chosen from a prior byte prefix. The current
event may encode earlier successful witnesses, so this is a relative bound. -/
theorem stopped_source_witness_step_success_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice)
    (position word trial passed : Choice → Nat)
    (current : Set Ω)
    (hQuarter : ∀ index,
      4 * (passingSamples (candidateWord (word index))).card ≤
        candidateWord (word index) - 3)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected ω = index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = index} ∩ current) ∩
        {ω | primePhaseStep witnessPass
          (.witness (trial index) (word index) (passed index))
          (sampleLoop (candidateWord (word index) - 3) 128
            (fun byte => bytes byte ω) 256 (position index)).1 =
            (if passed index + 1 = 80 then .found (word index)
             else .witness (trial index) (word index)
               (passed index + 1))}) ≤
      (1 : ℝ) / 4 * P.real current := by
  let H : Choice → Nat := fun index =>
    (sourceWitnessHM (word index)).1
  let M : Choice → Nat := fun index =>
    (sourceWitnessHM (word index)).2
  have hParameters (index : Choice) := sourceWitnessHM_valid (word index)
  have hEvent (index : Choice) :
      {ω | primePhaseStep witnessPass
        (.witness (trial index) (word index) (passed index))
        (sampleLoop (candidateWord (word index) - 3) 128
          (fun byte => bytes byte ω) 256 (position index)).1 =
          (if passed index + 1 = 80 then .found (word index)
           else .witness (trial index) (word index)
             (passed index + 1))} =
      {ω | ∃ value,
        (sampleLoop (candidateWord (word index) - 3) 128
          (fun byte => bytes byte ω) 256 (position index)).1 = some value ∧
        witnessPass (candidateWord (word index)) (2 + value) = true} := by
    ext ω
    exact witness_step_success_iff (trial index) (word index)
      (passed index) (position index) (fun byte => bytes byte ω)
  simp_rw [hEvent]
  exact stopped_source_one_witness_pass_probability_on
    P bytes hIndependent hMeasurable hUniform selected position
    (fun index => candidateWord (word index)) (fun _ => 128)
    H M current
    (fun index => (hParameters index).1)
    (fun index => (hParameters index).2.1)
    (fun index => (hParameters index).2.2.1)
    (fun index => (hParameters index).2.2.2.1)
    (fun index => (hParameters index).2.2.2.2.1)
    (fun index => (hParameters index).2.2.2.2.2)
    hQuarter hPrefixCurrent

end Cryptopals.Rsa39SourceWitnessStep
