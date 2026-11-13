import SchoofTrialPrimeProgram

set_option autoImplicit false
set_option Elab.async false

/-! Complete value/first-rejection/count semantics of the actual host
divisor loop, rather than only the older full finite reference scan. -/
namespace Cryptopals.SchoofTrialPrimeMeaning

open SchoofTrialPrimeProgram

theorem loop_accept (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor) :
    (loop csharp value divisor two).prime = true ↔
      ∀ candidate, divisor ≤ candidate → candidate ≤ value.sqrt → value%candidate ≠ 0 := by
  rw [loop]
  dsimp only
  split
  · rename_i running
    have within := (active_iff csharp value divisor (by omega)).mp running
    split
    · rename_i zero
      simp only [Bool.false_eq_true, false_iff]
      intro all
      exact all divisor (Nat.le_refl _) within zero
    · rename_i nonzero
      rw [loop_accept csharp value (divisor+1) (by omega)]
      constructor
      · intro later candidate lower upper
        by_cases same : candidate = divisor
        · simpa only [same] using nonzero
        · exact later candidate (by omega) upper
      · intro all candidate lower upper
        exact all candidate (by omega) upper
  · rename_i stopped
    constructor
    · intro _ candidate lower upper
      have notWithin : ¬ divisor ≤ value.sqrt := (active_iff csharp value divisor (by omega)).not.mp stopped
      omega
    · intro _
      rfl
termination_by value+1-divisor
decreasing_by have bound := active_le_value csharp value divisor two (by assumption); omega

theorem natural_correct (csharp : Bool) (value : Nat) :
    (compute csharp (value : Int)).prime = true ↔ Nat.Prime value := by
  by_cases large : 2 ≤ value
  · have allowed : ¬ (value : Int) < 2 := by omega
    simp only [compute, allowed, ↓reduceIte, Int.toNat_natCast]
    rw [loop_accept]
    constructor
    · intro all
      exact Nat.prime_def_le_sqrt.mpr ⟨large, fun divisor two within divides =>
        all divisor two within (Nat.mod_eq_zero_of_dvd divides)⟩
    · intro prime divisor two within zero
      exact (Nat.prime_def_le_sqrt.mp prime).2 divisor two within (Nat.dvd_of_mod_eq_zero zero)
  · have small : (value : Int) < 2 := by omega
    rw [rejected_below_two csharp value small]
    simp only [Bool.false_eq_true, false_iff]
    intro prime
    exact large prime.two_le

theorem raw_correct (csharp : Bool) (value : Int) :
    (compute csharp value).prime = true ↔ 2 ≤ value ∧ Nat.Prime value.toNat := by
  by_cases small : value < 2
  · rw [rejected_below_two csharp value small]
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro large
    omega
  · have casted : (value.toNat : Int) = value := by omega
    constructor
    · intro accepted
      refine ⟨by omega, ?_⟩
      apply (natural_correct csharp value.toNat).mp
      simpa only [casted] using accepted
    · rintro ⟨_, prime⟩
      simpa only [casted] using (natural_correct csharp value.toNat).mpr prime

theorem loop_counts (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor) :
    (loop csharp value divisor two).cursor = divisor+(loop csharp value divisor two).increments ∧
      (loop csharp value divisor two).increments ≤ (loop csharp value divisor two).tests ∧
      (loop csharp value divisor two).tests ≤ value.sqrt+1-divisor := by
  rw [loop]
  dsimp only
  split
  · rename_i running
    have within := (active_iff csharp value divisor (by omega)).mp running
    split
    · dsimp only
      exact ⟨by omega, by omega, by omega⟩
    · have later := loop_counts csharp value (divisor+1) (by omega)
      dsimp only
      exact ⟨by omega, by omega, by omega⟩
  · dsimp only
    exact ⟨by omega, by omega, by omega⟩
termination_by value+1-divisor
decreasing_by have bound := active_le_value csharp value divisor two (by assumption); omega

theorem cursor_bound (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor) :
    divisor ≤ (loop csharp value divisor two).cursor ∧
      (loop csharp value divisor two).cursor ≤ max divisor (value.sqrt+1) := by
  have counted := loop_counts csharp value divisor two
  omega

theorem first_factor (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor) (factor : Nat)
    (returned : (loop csharp value divisor two).factor = some factor) :
    divisor ≤ factor ∧ factor ≤ value.sqrt ∧ value%factor = 0 ∧
      ∀ candidate, divisor ≤ candidate → candidate < factor → value%candidate ≠ 0 := by
  rw [loop] at returned
  dsimp only at returned
  split at returned
  · rename_i running
    have within := (active_iff csharp value divisor (by omega)).mp running
    split at returned
    · rename_i zero
      have same := Option.some.inj returned
      subst factor
      exact ⟨Nat.le_refl _, within, zero, fun candidate lower upper => by omega⟩
    · rename_i nonzero
      have later := first_factor csharp value (divisor+1) (by omega) factor returned
      refine ⟨by omega, later.2.1, later.2.2.1, ?_⟩
      intro candidate lower upper
      by_cases same : candidate = divisor
      · simpa only [same] using nonzero
      · exact later.2.2.2 candidate (by omega) upper
  · cases returned
termination_by value+1-divisor
decreasing_by have bound := active_le_value csharp value divisor two (by assumption); omega

end Cryptopals.SchoofTrialPrimeMeaning
