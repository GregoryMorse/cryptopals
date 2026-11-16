import Rsa39CursorTable
import Rsa39FirstAcceptedLabel

/-!
The successful output branch of the byte-cursor sampler is the first
accepted entry of its finite raw-word table. This complements the existing
all-rejected event theorem and preserves the source's early stop.
-/

namespace Cryptopals.Rsa39CursorOutput

open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39CursorTable
open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39MillerRabinSource

theorem firstGood_map_output
    {Raw Value : Type*} (label : Raw → Value)
    (good : Value → Bool) (draws : List Raw) :
    firstGood good (draws.map label) =
      (firstGood (fun raw => good (label raw)) draws).map label := by
  induction draws with
  | nil => rfl
  | cons raw rest ih =>
      simp only [List.map_cons, firstGood]
      by_cases hAccept : good (label raw) = true
      · simp [hAccept]
      · simp [hAccept, ih]

theorem sampleLoop_value_eq_firstGood
    (bound width fuel cursor : Nat) (bytes : Nat → Fin 256) :
    (sampleLoop bound width bytes fuel cursor).1 =
      firstGood (fun value : Nat => decide (value < bound))
        (List.ofFn (fun attempt : Fin fuel =>
          sourceValue bound bytes (cursor + attempt.val * width) width)) := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop, firstGood]
  | succ fuel ih =>
      have hTail :
          List.ofFn (fun attempt : Fin fuel =>
            sourceValue bound bytes
              (cursor + width + attempt.val * width) width) =
          List.ofFn (fun attempt : Fin fuel =>
            sourceValue bound bytes
              (cursor + attempt.succ.val * width) width) := by
        congr 1
        funext attempt
        congr 1
        simp [Nat.succ_mul, Nat.add_assoc, Nat.add_comm,
          Nat.add_left_comm]
      rw [List.ofFn_succ]
      simp only [Fin.val_zero, Nat.zero_mul, Nat.add_zero, firstGood,
        sampleLoop, decide_eq_true_eq]
      by_cases hAccept : sourceValue bound bytes cursor width < bound
      · simp [hAccept]
      · simp only [hAccept, ↓reduceIte]
        rw [← hTail]
        exact ih (cursor + width)

/-- The actual source result is the first accepted masked raw word in the
256-entry table obtained from the bytes at this cursor. -/
theorem sampleLoop_value_eq_raw_table
    (bound width H M cursor : Nat) (bytes : Nat → Fin 256)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M) :
    (sampleLoop bound width bytes 256 cursor).1 =
      (firstGood (rawGood H M bound)
        (List.ofFn (fun attempt : Fin 256 =>
          Fin.cast hRaw
            (sourceRawTableEquiv cursor width
              (fun index => bytes index.val) attempt)))).map
        (fun raw => raw.val % (2 * M)) := by
  let table : Fin 256 → Fin (H * (2 * M)) :=
    fun attempt => Fin.cast hRaw
      (sourceRawTableEquiv cursor width
        (fun index => bytes index.val) attempt)
  have hValues :
      List.ofFn (fun attempt : Fin 256 =>
        sourceValue bound bytes (cursor + attempt.val * width) width) =
      (List.ofFn table).map (fun raw => raw.val % (2 * M)) := by
    rw [← List.ofFn_comp']
    apply congrArg (fun values : Fin 256 → Nat => List.ofFn values)
    funext attempt
    rw [sourceValue_eq_table bound cursor width bytes attempt, hMask]
    rfl
  rw [sampleLoop_value_eq_firstGood, hValues,
    firstGood_map_output]
  rfl

/-- The source's successful passing-witness event is precisely the finite
selected-first-hit event counted in `Rsa39FirstAcceptedLabel`. -/
theorem sampleLoop_pass_iff_selected_table
    (modulus width H M cursor : Nat) (bytes : Nat → Fin 256)
    (hM : 0 < M)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size (modulus - 3)) = 2 * M) :
    (∃ value,
      (sampleLoop (modulus - 3) width bytes 256 cursor).1 = some value ∧
        witnessPass modulus (2 + value) = true) ↔
      (fun attempt : Fin 256 =>
        Fin.cast hRaw
          (sourceRawTableEquiv cursor width
            (fun index => bytes index.val) attempt)) ∈
        rawSelectedOutputEvent H M (modulus - 3) 256 hM
          (selectedWitnessResidues modulus M) := by
  let table : Fin 256 → Fin (H * (2 * M)) :=
    fun attempt => Fin.cast hRaw
      (sourceRawTableEquiv cursor width
        (fun index => bytes index.val) attempt)
  have hOutput := sampleLoop_value_eq_raw_table
    (modulus - 3) width H M cursor bytes hRaw hMask
  change (∃ value,
    (sampleLoop (modulus - 3) width bytes 256 cursor).1 = some value ∧
      witnessPass modulus (2 + value) = true) ↔
    table ∈ rawSelectedOutputEvent H M (modulus - 3) 256 hM
      (selectedWitnessResidues modulus M)
  rw [rawSelectedOutputEvent, selectedOutputEvent_iff]
  constructor
  · rintro ⟨value, hSome, hPass⟩
    have hRange := sampleLoop_some_lt
      (modulus - 3) width 256 cursor value bytes hSome
    rw [hOutput] at hSome
    change (firstGood (rawGood H M (modulus - 3))
      (List.ofFn table)).map (fun raw => raw.val % (2 * M)) =
        some value at hSome
    cases hFirst : firstGood (rawGood H M (modulus - 3))
        (List.ofFn table) with
    | none =>
        rw [hFirst] at hSome
        cases hSome
    | some raw =>
        rw [hFirst] at hSome
        simp only [Option.map_some, Option.some.injEq] at hSome
        have hSelected : maskedWord H M hM raw ∈
            selectedWitnessResidues modulus M := by
          simp only [selectedWitnessResidues, Finset.mem_filter,
            Finset.mem_univ, true_and]
          change raw.val % (2 * M) < modulus - 3 ∧
            witnessPass modulus (2 + raw.val % (2 * M)) = true
          rw [hSome]
          exact ⟨hRange, hPass⟩
        refine ⟨raw, ?_, rfl⟩
        simpa [selectedRawWords] using hSelected
  · rintro ⟨raw, hSelectedRaw, hFirst⟩
    have hSelected : maskedWord H M hM raw ∈
        selectedWitnessResidues modulus M := by
      simpa [selectedRawWords] using hSelectedRaw
    have hPass : witnessPass modulus
        (2 + raw.val % (2 * M)) = true := by
      exact (Finset.mem_filter.mp hSelected).2.2
    refine ⟨raw.val % (2 * M), ?_, hPass⟩
    rw [hOutput, hFirst]
    rfl

end Cryptopals.Rsa39CursorOutput
