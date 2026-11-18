import FinitePrefixBudget
import UniformBelowStoppedWindow
import Mathlib.Data.Fin.Tuple.Basic

set_option autoImplicit false

/-! Closed-form counts for the outcome and consumed length of first
acceptance in a capped finite stream. -/
namespace Cryptopals.FiniteCappedSamplerCounts

open FiniteStoppedWindow FinitePrefixBudget UniformBelowSource UniformBelowStoppedWindow

variable {α : Type*} {total : Nat}

noncomputable def rejects (encode : α → Nat) (bound : Nat) : Nat :=
  count fun letter => bound ≤ encode letter

noncomputable def copies (encode : α → Nat) (value : Nat) : Nat :=
  count fun letter => encode letter = value

private theorem count_congr {Ω : Type*} {left right : Ω → Prop} (same : ∀ w, left w ↔ right w) :
    count left = count right :=
  Nat.card_congr (Equiv.subtypeEquivRight same)

private theorem count_empty {Ω : Type*} (event : Ω → Prop) (empty : ∀ w, ¬event w) : count event = 0 := by
  let : IsEmpty {w // event w} := ⟨fun sample => empty sample.val sample.property⟩
  simp [count]

private theorem all_words_count (α : Type*) (length : Nat) :
    count (fun _ : Words α length => True) = Nat.card α ^ length := by
  unfold count
  rw [Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => True.intro), Nat.card_fun, Nat.card_fin]

private theorem count_cons [Finite α] (first : α → Prop) (later : Words α total → Prop) :
    count (fun stream : Words α (total + 1) => first (stream 0) ∧ later (Fin.tail stream)) =
      count first * count later := by
  let split :
      {stream : Words α (total + 1) // first (stream 0) ∧ later (Fin.tail stream)} ≃
        ({letter // first letter} × {rest // later rest}) := {
    toFun stream := (⟨stream.val 0, stream.property.1⟩, ⟨Fin.tail stream.val, stream.property.2⟩)
    invFun pair := ⟨Fin.cons pair.1.val pair.2.val, by
      rw [Fin.cons_zero, Fin.tail_cons]
      exact ⟨pair.1.property, pair.2.property⟩⟩
    left_inv stream := Subtype.ext (Fin.cons_self_tail stream.val)
    right_inv pair := by
      apply Prod.ext
      · apply Subtype.ext
        exact Fin.cons_zero (α := fun _ : Fin (total + 1) => α) pair.1.val pair.2.val
      · apply Subtype.ext
        exact Fin.tail_cons (α := fun _ : Fin (total + 1) => α) pair.1.val pair.2.val }
  exact (Nat.card_congr split).trans (Nat.card_prod _ _)

private theorem zero_attempts (encode : α → Nat) (bound : Nat) (stream : Words α total) :
    sampleWords encode bound 0 stream = ⟨none, 0⟩ := by
  simp [sampleWords, capped, sample]

private theorem zero_words (encode : α → Nat) (bound attempts : Nat) (stream : Words α 0) :
    sampleWords encode bound attempts stream = ⟨none, 0⟩ := by
  simp [sampleWords, capped, sample]

theorem sampler_cons (encode : α → Nat) (bound attempts : Nat) (stream : Words α (total + 1)) :
    sampleWords encode bound (attempts + 1) stream =
      if encode (stream 0) < bound then ⟨some (encode (stream 0)), 1⟩
      else
        let later := sampleWords encode bound attempts (Fin.tail stream)
        ⟨later.answer, later.used + 1⟩ := by
  simp only [sampleWords, capped, List.ofFn_succ, List.take_succ_cons, sample, Fin.tail]

theorem valid_length (encode : α → Nat) (bound attempts : Nat) (stream : Words α total) :
    (sampleWords encode bound attempts stream).used ≤ min attempts total := by
  have cappedLength := used_le bound ((List.ofFn fun i => encode (stream i)).take attempts)
  simpa only [sampleWords, capped, List.length_take, List.length_ofFn] using cappedLength

private theorem positive_length (encode : α → Nat) (bound attempts value : Nat)
    (stream : Words α total) (accepted : (sampleWords encode bound attempts stream).answer = some value) :
    0 < (sampleWords encode bound attempts stream).used :=
  found_consumes bound _ value accepted

private theorem full_length (encode : α → Nat) (bound attempts : Nat)
    (stream : Words α total) (absent : (sampleWords encode bound attempts stream).answer = none) :
    (sampleWords encode bound attempts stream).used = min attempts total := by
  have used := none_uses_all bound _ absent
  simpa only [sampleWords, capped, List.length_take, List.length_ofFn] using used

private theorem first_iff (encode : α → Nat) (bound attempts value : Nat)
    (stream : Words α (total + 1)) (valid : value < bound) :
    sampleWords encode bound (attempts + 1) stream = ⟨some value, 1⟩ ↔ encode (stream 0) = value := by
  rw [sampler_cons]
  by_cases first : encode (stream 0) < bound
  · rw [ite_eq_left first]
    simp
  · rw [ite_eq_right first]
    constructor
    · intro measured
      have found : (sampleWords encode bound attempts (Fin.tail stream)).answer = some value :=
        congrArg Sample.answer measured
      have length : (sampleWords encode bound attempts (Fin.tail stream)).used + 1 = 1 :=
        congrArg Sample.used measured
      have positive := positive_length encode bound attempts value (Fin.tail stream) found
      omega
    · intro same
      exact (first (same.symm ▸ valid)).elim

private theorem after_first_iff (encode : α → Nat) (bound attempts value prior : Nat)
    (stream : Words α (total + 1)) :
    sampleWords encode bound (attempts + 1) stream = ⟨some value, prior + 1 + 1⟩ ↔
      bound ≤ encode (stream 0) ∧ sampleWords encode bound attempts (Fin.tail stream) = ⟨some value, prior + 1⟩ := by
  rw [sampler_cons]
  by_cases first : encode (stream 0) < bound
  · rw [ite_eq_left first]
    constructor
    · intro impossible
      have length : 1 = prior + 1 + 1 := congrArg Sample.used impossible
      omega
    · exact fun report => (Nat.not_le_of_gt first report.1).elim
  · rw [ite_eq_right first]
    simp only [Nat.le_of_not_gt first, true_and]
    cases sampleWords encode bound attempts (Fin.tail stream)
    simp only [Sample.mk.injEq, Nat.add_right_cancel_iff]

private theorem absent_cons_iff (encode : α → Nat) (bound attempts : Nat) (stream : Words α (total + 1)) :
    (sampleWords encode bound (attempts + 1) stream).answer = none ↔
      bound ≤ encode (stream 0) ∧ (sampleWords encode bound attempts (Fin.tail stream)).answer = none := by
  rw [sampler_cons]
  by_cases first : encode (stream 0) < bound
  · simp [first, Nat.not_le_of_gt first]
  · simp [first, Nat.le_of_not_gt first]

theorem acceptance_count [Finite α] (encode : α → Nat) (bound attempts length value prior : Nat)
    (valid : value < bound) (withinAttempts : prior < attempts) (withinLength : prior < length) :
    count (fun stream : Words α length => sampleWords encode bound attempts stream = ⟨some value, prior + 1⟩) =
      rejects encode bound ^ prior * copies encode value * Nat.card α ^ (length - (prior + 1)) := by
  induction length generalizing attempts prior with
  | zero => omega
  | succ length ih =>
    cases attempts with
    | zero => omega
    | succ attempts =>
      cases prior with
      | zero =>
        have same (stream : Words α (length + 1)) :
            sampleWords encode bound (attempts + 1) stream = ⟨some value, 1⟩ ↔
              encode (stream 0) = value ∧ True := by
          simpa only [and_true] using first_iff encode bound attempts value stream valid
        rw [count_congr same]
        simpa only [copies, all_words_count, Nat.zero_add, pow_zero, one_mul, Nat.succ_sub_succ, Nat.sub_zero] using
          count_cons (total := length) (fun letter => encode letter = value) (fun _ => True)
      | succ prior =>
        rw [count_congr (after_first_iff encode bound attempts value prior),
          count_cons (fun letter => bound ≤ encode letter)
            (fun stream : Words α length => sampleWords encode bound attempts stream = ⟨some value, prior + 1⟩),
          ih attempts prior (by omega) (by omega)]
        have lengthEq : length + 1 - (prior + 1 + 1) = length - (prior + 1) := by omega
        rw [lengthEq, Nat.pow_succ]
        change rejects encode bound * (rejects encode bound ^ prior * _ * _) = _
        ac_rfl

theorem exhaustion_count [Finite α] (encode : α → Nat) (bound attempts length : Nat) :
    count (fun stream : Words α length => (sampleWords encode bound attempts stream).answer = none) =
      rejects encode bound ^ min attempts length * Nat.card α ^ (length - min attempts length) := by
  induction length generalizing attempts with
  | zero => simp [zero_words, all_words_count]
  | succ length ih =>
    cases attempts with
    | zero => simp [zero_attempts, all_words_count]
    | succ attempts =>
      rw [count_congr (absent_cons_iff encode bound attempts),
        count_cons (fun letter => bound ≤ encode letter)
          (fun stream : Words α length => (sampleWords encode bound attempts stream).answer = none),
        ih attempts]
      have minimum : min (attempts + 1) (length + 1) = min attempts length + 1 := by omega
      have remaining : length + 1 - (min attempts length + 1) = length - min attempts length := by omega
      rw [minimum, remaining, Nat.pow_succ]
      change rejects encode bound * (rejects encode bound ^ min attempts length * _) = _
      ac_rfl

noncomputable def reportCount (encode : α → Nat) (bound attempts length : Nat) : Sample → Nat
  | ⟨none, used⟩ =>
      if used = min attempts length then
        rejects encode bound ^ used * Nat.card α ^ (length - used)
      else 0
  | ⟨some _, 0⟩ => 0
  | ⟨some value, prior + 1⟩ =>
      if value < bound ∧ prior < min attempts length then
        rejects encode bound ^ prior * copies encode value * Nat.card α ^ (length - (prior + 1))
      else 0

theorem exact_report_count [Finite α] (encode : α → Nat) (bound attempts length : Nat) (report : Sample) :
    count (fun stream : Words α length => sampleWords encode bound attempts stream = report) =
      reportCount encode bound attempts length report := by
  rcases report with ⟨answer, used⟩
  cases answer with
  | none =>
    by_cases correct : used = min attempts length
    · subst used
      rw [reportCount, ite_eq_left rfl]
      rw [count_congr (right := fun stream => (sampleWords encode bound attempts stream).answer = none) ?_,
        exhaustion_count]
      intro stream
      constructor
      · exact congrArg Sample.answer
      · intro absent
        have lengthEq := full_length encode bound attempts stream absent
        cases result : sampleWords encode bound attempts stream with
        | mk outcome consumption =>
          rw [result] at absent lengthEq
          simp only [Sample.mk.injEq]
          exact ⟨absent, lengthEq⟩
    · rw [reportCount, ite_eq_right correct]
      apply count_empty
      intro stream same
      have absent := congrArg Sample.answer same
      have consumption := congrArg Sample.used same
      exact correct (consumption.symm.trans (full_length encode bound attempts stream absent))
  | some value =>
    cases used with
    | zero =>
      apply count_empty
      intro stream same
      have positive := positive_length encode bound attempts value stream (congrArg Sample.answer same)
      rw [same] at positive
      exact Nat.lt_irrefl 0 positive
    | succ prior =>
      by_cases valid : value < bound ∧ prior < min attempts length
      · rw [reportCount, ite_eq_left valid]
        exact acceptance_count encode bound attempts length value prior valid.1
          (valid.2.trans_le (Nat.min_le_left _ _)) (valid.2.trans_le (Nat.min_le_right _ _))
      · rw [reportCount, ite_eq_right valid]
        apply count_empty
        intro stream same
        have letter := answer_in_range bound _ value (congrArg Sample.answer same)
        have consumption := valid_length encode bound attempts stream
        rw [same] at consumption
        exact valid ⟨letter, consumption⟩

end Cryptopals.FiniteCappedSamplerCounts
