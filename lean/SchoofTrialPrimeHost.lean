import SchoofTrialPrimeWork
import SchoofPrimeSearch

set_option autoImplicit false
set_option Elab.async false

/-! Algorithmic agreement with the existing manual reference and the
fixed-width C# cursor/operand domain. This is arithmetic refinement,
not verification of a native runtime or compiler. -/
namespace Cryptopals.SchoofTrialPrimeHost

open SchoofTrialPrimeProgram SchoofTrialPrimeMeaning

theorem bool_truth (left right : Bool) (same : left = true ↔ right = true) : left = right := by
  cases left <;> cases right <;> simp_all

theorem policies_agree (value : Int) : (compute false value).prime = (compute true value).prime :=
  bool_truth _ _ ((raw_correct false value).trans (raw_correct true value).symm)

theorem reference_agrees (csharp : Bool) (value : Nat) :
    (compute csharp (value : Int)).prime = SchoofPrimeSearch.trialPrime value :=
  bool_truth _ _ ((natural_correct csharp value).trans (SchoofPrimeSearch.trial_prime_correct value).symm)

theorem square_rejected (csharp : Bool) (factor : Nat) (two : 2 ≤ factor) :
    (compute csharp ((factor*factor : Nat) : Int)).prime = false := by
  apply Bool.eq_false_of_not_eq_true
  intro accepted
  have prime := (natural_correct csharp (factor*factor)).mp accepted
  exact (Nat.prime_def_le_sqrt.mp prime).2 factor two (Nat.le_sqrt.mpr (Nat.le_refl _)) ⟨factor, rfl⟩

theorem even_rejected (csharp : Bool) (value : Nat) (large : 2 < value) (even : value%2 = 0) :
    (compute csharp (value : Int)).prime = false := by
  apply Bool.eq_false_of_not_eq_true
  intro accepted
  have prime := (natural_correct csharp value).mp accepted
  rcases prime.eq_two_or_odd with same | odd <;> omega

theorem int32_loop_counters (value : Nat) (fits : value ≤ 2147483647) :
    (loop true value 2 (by decide)).cursor ≤ 46341 ∧
      (loop true value 2 (by decide)).tests ≤ 46339 := by
  have root : value.sqrt < 46341 := Nat.sqrt_lt.mpr (by omega)
  have cursor := cursor_bound true value 2 (by decide)
  have tests := (loop_counts true value 2 (by decide)).2.2
  omega

theorem int32_reached_operands (value divisor : Nat) (fits : value ≤ 2147483647)
    (two : 2 ≤ divisor) (running : active true value divisor) :
    divisor ≤ 46340 ∧ divisor+1 ≤ 2147483647 ∧
      value/divisor ≤ 2147483647 ∧ value%divisor ≤ 2147483647 := by
  have root : value.sqrt < 46341 := Nat.sqrt_lt.mpr (by omega)
  have within := (active_iff true value divisor (by omega)).mp running
  have quotient := Nat.div_le_self value divisor
  have remainder := Nat.mod_lt value (show 0 < divisor by omega)
  omega

theorem int32_raw_counters (value : Int) (fits : value ≤ 2147483647) :
    (compute true value).cursor ≤ 46341 ∧ (compute true value).tests ≤ 46339 := by
  unfold compute
  dsimp only
  split
  · change 2 ≤ 46341 ∧ 0 ≤ 46339
    exact ⟨by decide, by decide⟩
  · have bound : value.toNat ≤ 2147483647 := by omega
    exact int32_loop_counters value.toNat bound

end Cryptopals.SchoofTrialPrimeHost
