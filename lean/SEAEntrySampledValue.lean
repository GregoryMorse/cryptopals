import SEAEntryPrimalityWork
import UniformBelowSource

set_option autoImplicit false
set_option Elab.async false

/-! Value semantics of the actual bounded row and witness schedule.
These statements apply before the primality of the input is known. -/
namespace Cryptopals.SEAEntrySampledValue

open SEAEntrySamplerWork (Words)
open SEAEntryPrimalityWork (Tables)

local notation "masked" => fun (bound : Nat) (bytes : List SEAEntryByteWork.Byte) =>
  SEAEntryByteWork.Report.value (SEAEntryByteWork.compute bytes) % SEAEntrySamplerWork.range bound

theorem sampler_loop_value (bound cap fuel : Nat) (words : Words) (within : fuel ≤ cap) :
    (SEAEntrySamplerWork.loop bound cap fuel words).value =
      (UniformBelowSource.sample bound (List.ofFn
        (fun i : Fin fuel => masked bound (words (cap - fuel + i.val))))).answer := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
      rw [List.ofFn_succ]
      have tail : List.ofFn (fun i : Fin fuel => masked bound (words (cap - (fuel + 1) + i.succ.val))) =
          List.ofFn (fun i : Fin fuel => masked bound (words (cap - fuel + i.val))) := by
        apply congrArg List.ofFn
        funext i
        have same : cap - (fuel + 1) + i.succ.val = cap - fuel + i.val := by
          simp only [Fin.val_succ]
          omega
        rw [same]
      rw [tail]
      simp only [Fin.val_zero, Nat.add_zero, SEAEntrySamplerWork.loop, UniformBelowSource.sample]
      change ((if masked bound (words (cap - (fuel + 1))) < bound then _ else _) : SEAEntrySamplerWork.Report).value =
        ((if masked bound (words (cap - (fuel + 1))) < bound then _ else _) : UniformBelowSource.Sample).answer
      by_cases accepts : masked bound (words (cap - (fuel + 1))) < bound
      · simp only [accepts, ite_true]
      · simp only [accepts, ite_false]
        exact ih (by omega)

theorem sampler_value (bound cap : Nat) (words : Words) (positive : 0 < bound) :
    (SEAEntrySamplerWork.compute bound cap words).value =
      (UniformBelowSource.sample bound (List.ofFn
        (fun i : Fin cap => masked bound (words i.val)))).answer := by
  simp only [SEAEntrySamplerWork.compute, Nat.ne_of_gt positive, ite_false]
  simpa only [Nat.sub_self, Nat.zero_add] using sampler_loop_value bound cap cap words le_rfl

def RowPasses (n cap : Nat) (words : Words) : Prop :=
  ∃ value, (SEAEntrySamplerWork.compute (n - 3) cap words).value = some value ∧
    Rsa39MillerRabinSource.witnessPass n (2 + value) = true

private theorem suffix_succ (rounds fuel : Nat) (within : fuel + 1 ≤ rounds) (P : Nat → Prop) :
    (∀ i, rounds - (fuel + 1) ≤ i → i < rounds → P i) ↔
      P (rounds - (fuel + 1)) ∧ ∀ i, rounds - fuel ≤ i → i < rounds → P i := by
  constructor
  · intro all
    exact ⟨all _ le_rfl (by omega), fun i start upper => all i (by omega) upper⟩
  · rintro ⟨first, rest⟩ i start upper
    by_cases initial : i = rounds - (fuel + 1)
    · simpa only [initial] using first
    · exact rest i (by omega) upper

theorem sampled_success_iff (csharp : Bool) (n rounds cap fuel : Nat) (tables : Tables)
    (positive : 0 < n) (within : fuel ≤ rounds) :
    (SEAEntryPrimalityWork.sampled csharp n (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts cap rounds fuel tables).value = some true ↔
      ∀ i, rounds - fuel ≤ i → i < rounds → RowPasses n cap (tables i) := by
  induction fuel with
  | zero => simp [SEAEntryPrimalityWork.sampled]; omega
  | succ fuel ih =>
      rw [suffix_succ rounds fuel within (fun i => RowPasses n cap (tables i))]
      let first := rounds - (fuel + 1)
      cases taken : (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).value with
      | none =>
          have misses : ¬ RowPasses n cap (tables first) := by
            rintro ⟨value, report, _⟩
            rw [taken] at report
            cases report
          simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl,
            taken, reduceCtorEq, misses, false_and]
      | some value =>
          have test := SEAEntryWitnessWork.source_erasure csharp n (2 + value) positive
          have row : RowPasses n cap (tables first) ↔ Rsa39MillerRabinSource.witnessPass n (2 + value) = true := by
            constructor
            · rintro ⟨other, report, passed⟩
              have same := Option.some.inj (taken.symm.trans report)
              simpa only [same] using passed
            · intro passed
              exact ⟨value, taken, passed⟩
          by_cases pass : Rsa39MillerRabinSource.witnessPass n (2 + value) = true
          · simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl,
              taken, test, row, pass, ite_true, true_and]
            exact ih (by omega)
          · simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl,
              taken, test, row, pass, ite_false, Option.some.injEq, Bool.false_eq_true, false_and]

theorem sampled_none (csharp : Bool) (n odd shifts rounds cap fuel : Nat) (tables : Tables)
    (within : fuel ≤ rounds)
    (absent : (SEAEntryPrimalityWork.sampled csharp n odd shifts cap rounds fuel tables).value = none) :
    ∃ i, rounds - fuel ≤ i ∧ i < rounds ∧
      (SEAEntrySamplerWork.compute (n - 3) cap (tables i)).value = none := by
  induction fuel with
  | zero => simp [SEAEntryPrimalityWork.sampled] at absent
  | succ fuel ih =>
      let first := rounds - (fuel + 1)
      cases taken : (SEAEntrySamplerWork.compute (n - 3) cap (tables first)).value with
      | none => exact ⟨first, le_rfl, by dsimp [first]; omega, taken⟩
      | some value =>
          simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl, taken] at absent
          split at absent
          · obtain ⟨i, start, upper, missing⟩ := ih (by omega) absent
            exact ⟨i, by omega, upper, missing⟩
          · cases absent

open SEAEntryScreenWork in
theorem large_screen (n : Nat) (large : 64 ≤ n) :
    (compute n).verdict = if (scan true n small).found then some false else none := by
  have missing : (scan false n small).found = false := by
    rw [scan_erasure]
    apply Bool.eq_false_iff.mpr
    intro found
    obtain ⟨d, member, equal⟩ := List.any_eq_true.mp found
    have same : n = d := by simpa [test] using equal
    have smallValue := Nat.size_le.mp (small_bits d member)
    omega
  simp only [compute, missing, Bool.false_eq_true, ite_false, show ¬ n < 2 by omega]

theorem large_even_rejected (csharp : Bool) (n rounds cap : Nat) (tables : Tables)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) (even : n % 2 = 0) :
    (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value = some false := by
  have divides : (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found = true := by
    rw [SEAEntryScreenWork.scan_erasure]
    exact List.any_eq_true.mpr ⟨2, by decide, by simp [SEAEntryScreenWork.test, even]⟩
  simp only [SEAEntryPrimalityWork.compute, Nat.ne_of_gt positive, ite_false, large_screen n (by omega),
    divides, ite_true]

end Cryptopals.SEAEntrySampledValue
