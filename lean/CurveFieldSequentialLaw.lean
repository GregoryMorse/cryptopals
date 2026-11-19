import SEAEntrySampledValue
import SEAEntryByteLaw
import UniformBelowStreamEquiv

set_option autoImplicit false
set_option Elab.async false

/-! The large-field witness schedule consumes the stream only up to the
first exhausted sample or rejecting witness. Its value and draw count
are functions of the finite trace of bounded samples. -/
namespace Cryptopals.CurveFieldSequentialLaw

open SEAEntrySamplerWork (Words range width)
open SEAEntryByteWork (Byte)
open SEAEntryPrimalityWork (Tables)
open UniformBelowSource (Sample sample)

private def masked (bound : Nat) (bytes : List Byte) : Nat :=
  (SEAEntryByteWork.compute bytes).value % range bound

private def rowSample (bound cap : Nat) (words : Words) : Sample :=
  sample bound (List.ofFn fun i : Fin cap => masked bound (words i.val))

private theorem loop_draws_eq (bound cap fuel : Nat) (words : Words) (within : fuel ≤ cap) :
    (SEAEntrySamplerWork.loop bound cap fuel words).draws =
      (sample bound (List.ofFn fun i : Fin fuel => masked bound (words (cap - fuel + i.val)))).used := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
      rw [List.ofFn_succ]
      have shifted : List.ofFn (fun i : Fin fuel => masked bound (words (cap - (fuel + 1) + i.succ.val))) =
          List.ofFn (fun i : Fin fuel => masked bound (words (cap - fuel + i.val))) := by
        apply congrArg List.ofFn
        funext i
        have index : cap - (fuel + 1) + i.succ.val = cap - fuel + i.val := by
          simp only [Fin.val_succ]
          omega
        rw [index]
      rw [shifted]
      simp only [Fin.val_zero, Nat.add_zero, SEAEntrySamplerWork.loop, sample]
      change ((if masked bound (words (cap - (fuel + 1))) < bound then _ else _)
        : SEAEntrySamplerWork.Report).draws =
        ((if masked bound (words (cap - (fuel + 1))) < bound then _ else _) : Sample).used
      by_cases accepts : masked bound (words (cap - (fuel + 1))) < bound
      · simp only [accepts, ite_true]
      · simp only [accepts, ite_false, ih (by omega)]

theorem row_sample_report (bound cap : Nat) (words : Words) (positive : 0 < bound) :
    ((SEAEntrySamplerWork.compute bound cap words).value, (SEAEntrySamplerWork.compute bound cap words).draws) =
      ((rowSample bound cap words).answer, (rowSample bound cap words).used) := by
  apply Prod.ext
  · exact SEAEntrySampledValue.sampler_value bound cap words positive
  · simp only [SEAEntrySamplerWork.compute, Nat.ne_of_gt positive, ite_false, rowSample]
    simpa only [Nat.sub_self, Nat.zero_add] using loop_draws_eq bound cap cap words le_rfl

def summarize (n : Nat) : List Sample → Option Bool × Nat
  | [] => (some true, 0)
  | report :: later =>
      match report.answer with
      | none => (none, report.used)
      | some value =>
          if Rsa39MillerRabinSource.witnessPass n (2 + value) then
            let result := summarize n later
            (result.1, report.used + result.2)
          else (some false, report.used)

private def rowSamples (bound rounds cap fuel : Nat) (tables : Tables) : List Sample :=
  List.ofFn fun row : Fin fuel => rowSample bound cap (tables (rounds - fuel + row.val))

theorem sampled_report (csharp : Bool) (n rounds cap fuel : Nat) (tables : Tables)
    (positive : 0 < n - 3) (within : fuel ≤ rounds) :
    let report := SEAEntryPrimalityWork.sampled csharp n (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts cap rounds fuel tables
    (report.value, report.draws) = summarize n (rowSamples (n - 3) rounds cap fuel tables) := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
      rw [rowSamples, List.ofFn_succ]
      have shifted : List.ofFn (fun i : Fin fuel =>
          rowSample (n - 3) cap (tables (rounds - (fuel + 1) + i.succ.val))) =
          rowSamples (n - 3) rounds cap fuel tables := by
        unfold rowSamples
        apply congrArg List.ofFn
        funext i
        have index : rounds - (fuel + 1) + i.succ.val = rounds - fuel + i.val := by
          simp only [Fin.val_succ]
          omega
        rw [index]
      rw [shifted]
      simp only [Fin.val_zero, Nat.add_zero]
      let first := rounds - (fuel + 1)
      have pair := row_sample_report (n - 3) cap (tables first) positive
      have answer : (rowSample (n - 3) cap (tables first)).answer =
          (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).value :=
        (congrArg Prod.fst pair).symm
      have draws : (rowSample (n - 3) cap (tables first)).used =
          (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).draws :=
        (congrArg Prod.snd pair).symm
      cases taken : (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).value with
      | none =>
          simp only [SEAEntryPrimalityWork.sampled,
            summarize, ← show first = rounds - (fuel + 1) from rfl, answer, draws, taken]
      | some value =>
          have test := SEAEntryWitnessWork.source_erasure csharp n (2 + value) (by omega)
          by_cases pass : Rsa39MillerRabinSource.witnessPass n (2 + value) = true
          · simp only [SEAEntryPrimalityWork.sampled, summarize,
              ← show first = rounds - (fuel + 1) from rfl, answer, draws, taken, test, pass, ite_true]
            exact congrArg (fun result : Option Bool × Nat =>
              (result.1, (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).draws + result.2))
                (ih (by omega))
          · simp only [SEAEntryPrimalityWork.sampled, summarize,
              ← show first = rounds - (fuel + 1) from rfl, answer, draws, taken, test, pass,
              Bool.false_eq_true, ite_false]

abbrev RawWord (bound : Nat) := Fin (width bound) → Byte
abbrev RawStream (bound rounds cap : Nat) := Fin (cap * rounds) → RawWord bound

def rawRelayout (bound rounds cap : Nat) :
    SEAEntryByteLaw.RawTable bound rounds cap ≃ RawStream bound rounds cap :=
  UniformBelowStreamEquiv.relayout (fun bytes => masked bound (List.ofFn bytes)) bound rounds cap

def rawTrace (bound rounds cap : Nat) (words : RawStream bound rounds cap) : List Sample :=
  UniformBelowStreamEquiv.streamTrace (fun bytes => masked bound (List.ofFn bytes)) bound rounds cap words

theorem raw_trace_eq (bound rounds cap : Nat) (bytes : SEAEntryByteLaw.RawTable bound rounds cap) :
    rawTrace bound rounds cap (rawRelayout bound rounds cap bytes) =
      rowSamples bound rounds cap rounds (SEAEntryByteLaw.sourceTable bytes) := by
  unfold rawTrace rawRelayout
  rw [UniformBelowStreamEquiv.trace_preserved]
  unfold UniformBelowStreamEquiv.tableTrace rowSamples
  apply congrArg List.ofFn
  funext row
  change UniformBelowStreamLayout.rowReport (fun word => masked bound (List.ofFn word)) bound cap
      (List.ofFn (bytes row)) =
    rowSample bound cap (SEAEntryByteLaw.sourceTable bytes (rounds - rounds + row.val))
  simp only [UniformBelowStreamLayout.rowReport, UniformBelowSource.capped, List.map_ofFn,
    rowSample, Nat.sub_self, Nat.zero_add]
  have full : (List.ofFn (fun col : Fin cap => masked bound (List.ofFn (bytes row col)))).length ≤ cap := by
    rw [List.length_ofFn]
  change sample bound ((List.ofFn (fun col : Fin cap => masked bound (List.ofFn (bytes row col)))).take cap) = _
  rw [List.take_of_length_le full]
  apply congrArg (sample bound)
  apply congrArg List.ofFn
  funext col
  simp only [SEAEntryByteLaw.sourceTable, row.isLt, col.isLt, dite_true]

theorem sampled_stream_report (csharp : Bool) (n rounds cap : Nat)
    (bytes : SEAEntryByteLaw.RawTable (n - 3) rounds cap) (positive : 0 < n - 3) :
    let report := SEAEntryPrimalityWork.sampled csharp n (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts cap rounds rounds (SEAEntryByteLaw.sourceTable bytes)
    (report.value, report.draws) =
      summarize n (rawTrace (n - 3) rounds cap (rawRelayout (n - 3) rounds cap bytes)) := by
  rw [raw_trace_eq]
  exact sampled_report csharp n rounds cap rounds (SEAEntryByteLaw.sourceTable bytes) positive le_rfl

end Cryptopals.CurveFieldSequentialLaw
