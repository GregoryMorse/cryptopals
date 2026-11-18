import SEAObservationEntryWork
import Rsa39PrimeWitnessCompleteness

set_option autoImplicit false
set_option Elab.async false

/-! Prime completeness for the original SEA admission routine, including
the exact bounded-sampler exhaustion event on its supplied byte table. -/
namespace Cryptopals.SEAEntryPrimeCompleteness

open SEAEntrySamplerWork (Words)
open SEAEntryPrimalityWork (Tables)

def masked (bound : Nat) (word : List SEAEntryByteWork.Byte) : Nat :=
  (SEAEntryByteWork.compute word).value % SEAEntrySamplerWork.range bound

theorem loop_none_iff (bound limit fuel : Nat) (words : Words) (within : fuel ≤ limit) :
    (SEAEntrySamplerWork.loop bound limit fuel words).value = none ↔
      ∀ index, limit - fuel ≤ index → index < limit → bound ≤ masked bound (words index) := by
  induction fuel with
  | zero => simp [SEAEntrySamplerWork.loop]; omega
  | succ fuel ih =>
      let first := limit - (fuel + 1)
      have start : first + 1 = limit - fuel := by dsimp [first]; omega
      have firstLt : first < limit := by dsimp [first]; omega
      by_cases accepted : masked bound (words first) < bound
      · have impossible : ¬ (∀ index, first ≤ index → index < limit → bound ≤ masked bound (words index)) :=
          fun rejects => (Nat.not_le.mpr accepted) (rejects first le_rfl firstLt)
        simp only [SEAEntrySamplerWork.loop]
        change ((if masked bound (words first) < bound then _ else _) : SEAEntrySamplerWork.Report).value = none ↔
          ∀ index, first ≤ index → index < limit → bound ≤ masked bound (words index)
        simp only [accepted, ite_true, reduceCtorEq, impossible]
      · simp only [SEAEntrySamplerWork.loop]
        change ((if masked bound (words first) < bound then _ else _) : SEAEntrySamplerWork.Report).value = none ↔ _
        simp only [accepted, ite_false]
        rw [ih (by omega)]
        constructor
        · intro rest index lower upper
          by_cases initial : index = first
          · simpa only [initial] using Nat.le_of_not_gt accepted
          · exact rest index (by omega) upper
        · intro all index lower upper
          exact all index (by omega) upper

theorem sampler_some_iff (bound cap : Nat) (words : Words) (positive : 0 < bound) :
    (SEAEntrySamplerWork.compute bound cap words).value ≠ none ↔
      ∃ index < cap, masked bound (words index) < bound := by
  classical
  simp only [SEAEntrySamplerWork.compute, Nat.ne_of_gt positive, ite_false]
  change ¬ ((SEAEntrySamplerWork.loop bound cap cap words).value = none) ↔ _
  rw [loop_none_iff bound cap cap words le_rfl]
  simp only [Nat.sub_self, Nat.zero_le, true_implies]
  push Not
  rfl

open SEAEntryScreenWork in
theorem screen_prime (p : Nat) (prime : p.Prime) :
    (SEAEntryScreenWork.compute p).verdict =
      if p ∈ SEAEntryScreenWork.small then some true else none := by
  by_cases member : p ∈ small
  · have found : (scan false p small).found = true := by
      rw [scan_erasure]
      exact List.any_eq_true.mpr ⟨p, member, by simp [test]⟩
    simp [compute, found, member]
  · have missing : (scan false p small).found = false := by
      rw [scan_erasure]
      apply Bool.eq_false_iff.mpr
      intro found
      obtain ⟨d, listed, equal⟩ := List.any_eq_true.mp found
      have same : p = d := by simpa [test] using equal
      exact member (same.symm ▸ listed)
    have indivisible : (scan true p small).found = false := by
      rw [scan_erasure]
      apply Bool.eq_false_iff.mpr
      intro found
      obtain ⟨d, listed, rem⟩ := List.any_eq_true.mp found
      have divides : d ∣ p := Nat.dvd_of_mod_eq_zero (by simpa [test] using rem)
      rcases (Nat.dvd_prime prime).mp divides with one | same
      · simp [one, small] at listed
      · exact member (same ▸ listed)
    simp [compute, missing, indivisible, member, Nat.not_lt.mpr prime.two_le]

theorem arbitrary_witness_prime (p basis : Nat) (prime : p.Prime) (odd : p % 2 = 1) :
    Rsa39MillerRabinSource.witnessPass p basis = true := by
  by_cases zero : basis % p = 0
  · simp [Rsa39MillerRabinSource.witnessPass, zero]
  · have reduce : Rsa39MillerRabinSource.witnessPass p basis =
        Rsa39MillerRabinSource.witnessPass p (basis % p) := by
      simp [Rsa39MillerRabinSource.witnessPass]
    rw [reduce]
    have within := Nat.mod_lt basis prime.pos
    exact Rsa39PrimeWitnessCompleteness.witnessPass_of_prime p (basis % p) prime odd (by omega) (by omega)

def HasDraw (p cap : Nat) (words : Words) : Prop :=
  ∃ index < cap, masked (p - 3) (words index) < p - 3

theorem sampled_prime_iff (csharp : Bool) (p cap rounds fuel : Nat) (tables : Tables)
    (prime : p.Prime) (odd : p % 2 = 1) (large : 3 < p) (within : fuel ≤ rounds) :
    (SEAEntryPrimalityWork.sampled csharp p (SEAEntrySplitWork.compute (p - 1)).odd
      (SEAEntrySplitWork.compute (p - 1)).shifts cap rounds fuel tables).value = some true ↔
      ∀ i, rounds - fuel ≤ i → i < rounds → HasDraw p cap (tables i) := by
  induction fuel with
  | zero => simp [SEAEntryPrimalityWork.sampled]; omega
  | succ fuel ih =>
      let first := rounds - (fuel + 1)
      have start : first + 1 = rounds - fuel := by dsimp [first]; omega
      have firstLt : first < rounds := by dsimp [first]; omega
      have draw := sampler_some_iff (p - 3) cap (tables first) (by omega)
      cases taken : (SEAEntrySamplerWork.compute (p - 3) cap (tables first)).value with
      | none =>
          have impossible : ¬ (∀ i, first ≤ i → i < rounds → HasDraw p cap (tables i)) := by
            intro all
            exact (draw.mpr (all first le_rfl firstLt)) taken
          simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl, taken,
            reduceCtorEq, impossible]
      | some value =>
          have passed := arbitrary_witness_prime p (2 + value) prime odd
          have witness := (SEAEntryWitnessWork.source_erasure csharp p (2 + value) prime.pos).trans passed
          have firstDraw : HasDraw p cap (tables first) := draw.mp (by rw [taken]; exact Option.some_ne_none _)
          simp only [SEAEntryPrimalityWork.sampled, ← show first = rounds - (fuel + 1) from rfl, taken,
            witness, ite_true]
          rw [ih (by omega)]
          constructor
          · intro rest i lower upper
            by_cases initial : i = first
            · simpa only [initial] using firstDraw
            · exact rest i (by omega) upper
          · intro all i lower upper
            exact all i (by omega) upper

theorem prime_value_iff (csharp : Bool) (p rounds cap : Nat) (tables : Tables)
    (prime : p.Prime) (positive : 0 < rounds) :
    (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value = some true ↔
      p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (tables i) := by
  rw [SEAEntryPrimalityWork.compute]
  simp only [Nat.ne_of_gt positive, ite_false, screen_prime p prime]
  by_cases member : p ∈ SEAEntryScreenWork.small
  · have pBits := SEAEntryScreenWork.small_bits p member
    have small : p < 2 ^ 64 := Nat.size_le.mp (show p.size ≤ 64 by omega)
    simp only [member, ite_true, small, true_or]
  · have uneq : p ≠ 2 := by intro eq; subst p; exact member (by decide)
    have odd := prime.eq_two_or_odd.resolve_left uneq
    simp only [member, ite_false]
    by_cases small : p < 2 ^ 64
    · simp only [small, ite_true, true_or, iff_true]
      rw [SEAEntryPrimalityWork.fixed_value csharp p _ prime.pos]
      exact congrArg some (List.all_eq_true.mpr (fun basis _ => arbitrary_witness_prime p basis prime odd))
    · simp only [small, ite_false, false_or]
      have large : 3 < p := by omega
      exact (sampled_prime_iff csharp p cap rounds rounds tables prime odd large le_rfl).trans (by simp)

theorem admission_prime_iff (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : Tables) (prime : p.Prime) (positive : 0 < rounds)
    (curve : (SEAObservationCurveEntry.compute csharp p a b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw) :
    (SEAObservationEntryWork.compute csharp p a b raw rounds cap tables).accepted = true ↔
      p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (tables i) := by
  simpa only [SEAObservationEntryWork.accepted_iff, curve, matching, true_and, and_true] using
    prime_value_iff csharp p rounds cap tables prime positive

end Cryptopals.SEAEntryPrimeCompleteness
