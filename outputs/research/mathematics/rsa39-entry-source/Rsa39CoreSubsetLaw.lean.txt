import Rsa39StoppedOutputRatio
import Rsa39CandidatePrefixCausal

/-!
Exact subset law for the actual forced-bit candidate core. Four accepted
words map to each core, so every subset has the same bounded-retry factor,
even after an optional source call and a past-byte conditioning event.
-/

namespace Cryptopals.Rsa39CoreSubsetLaw

open Cryptopals.Rsa39StoppedOutputRatio
open Cryptopals.Rsa39SelectedOutputLaw
open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39SamplerMap
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

abbrev Core := Fin (2^1022)

def coreResidues (cores : Finset Core) : Finset (Fin (2 * (4 * 2^1022))) :=
  acceptedCoreEvent (2^1022) (by positivity) cores

theorem coreResidues_iff (cores : Finset Core) (residue : Fin (2 * (4 * 2^1022))) :
    residue ∈ coreResidues cores ↔ residue.val < 2^1024 ∧ coreOfWord residue.val ∈ cores := by
  have hPower : 4 * 2^1022 = 2^1024 := by decide
  simp only [coreResidues, acceptedCoreEvent, Finset.mem_image,
    Finset.mem_filter, Finset.mem_univ, true_and]
  constructor
  · rintro ⟨word, hCore, hEqual⟩
    have hValue := congrArg Fin.val hEqual
    change word.val = residue.val at hValue
    constructor
    · have := word.isLt; omega
    · change coreOfWord word.val ∈ cores at hCore
      rwa [hValue] at hCore
  · rintro ⟨hRange, hCore⟩
    have hRange' : residue.val < 4 * 2^1022 := by omega
    exact ⟨⟨residue.val, hRange'⟩, hCore, Fin.ext rfl⟩

theorem coreResidues_card (cores : Finset Core) : (coreResidues cores).card = 4 * cores.card :=
  acceptedCoreEvent_card (2^1022) (by positivity) cores

theorem coreResidues_below (cores : Finset Core) :
    ∀ residue ∈ coreResidues cores, residue.val < 2^1024 := by
  intro residue hMember
  exact ((coreResidues_iff cores residue).mp hMember).1

def CoreOutput (cores : Finset Core) (bytes : Nat → Fin 256) (offset : Nat) : Prop :=
  ∃ word, (sampleLoop (2^1024) 129 bytes 256 offset).1 = some word ∧ coreOfWord word ∈ cores

theorem coreOutput_iff_selected (cores : Finset Core) (bytes : Nat → Fin 256) (offset : Nat) :
    CoreOutput cores bytes offset ↔
      SelectedOutput (2^1024) 129 (4 * 2^1022) (coreResidues cores) bytes offset := by
  constructor
  · rintro ⟨word, hSome, hCore⟩
    have hRange := sampleLoop_some_lt (2^1024) 129 256 offset word bytes hSome
    have hWide : word < 2 * (4 * 2^1022) := by omega
    exact ⟨⟨word, hWide⟩, (coreResidues_iff cores _).mpr ⟨hRange, hCore⟩, hSome⟩
  · rintro ⟨residue, hMember, hSome⟩
    exact ⟨residue.val, hSome, ((coreResidues_iff cores residue).mp hMember).2⟩

theorem coreOutput_event_eq_selected {Ω : Type*}
    (cores : Finset Core) (bytes : Nat → Ω → Fin 256) (offset : Nat) :
    {ω | CoreOutput cores (fun index => bytes index ω) offset} =
      {ω | SelectedOutput (2^1024) 129 (4 * 2^1022) (coreResidues cores)
        (fun index => bytes index ω) offset} := by
  ext ω; exact coreOutput_iff_selected cores (fun index => bytes index ω) offset

theorem stopped_coreOutput_measurable
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (cores : Finset Core) (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent) :
    MeasurableSet (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | CoreOutput cores (fun byte => bytes byte ω) (position index)}) := by
  simp only [coreOutput_event_eq_selected]
  exact stopped_selectedOutput_measurable bytes hMeasurable (2^1024) 129 128 (4 * 2^1022)
    (by decide) (by positivity) (by decide) (coreResidues cores) selected position current hPrefix

theorem stopped_coreOutput_ratio_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (first second : Finset Core)
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent) :
    (second.card : ℝ) * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | CoreOutput first (fun byte => bytes byte ω) (position index)}) =
    (first.card : ℝ) * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | CoreOutput second (fun byte => bytes byte ω) (position index)}) := by
  have hRatio : second.card * (coreResidues first).card = first.card * (coreResidues second).card := by
    rw [coreResidues_card, coreResidues_card]; ring
  simp only [coreOutput_event_eq_selected]
  exact stopped_optional_selectedOutput_ratio_on P bytes hIndependent hMeasurable hUniform
    (2^1024) 129 128 (4 * 2^1022) first.card second.card (by decide) (by positivity) (by decide)
    (by decide) (by positivity) (coreResidues first) (coreResidues second)
    (coreResidues_below first) (coreResidues_below second) hRatio selected position current hPrefix

end Cryptopals.Rsa39CoreSubsetLaw
