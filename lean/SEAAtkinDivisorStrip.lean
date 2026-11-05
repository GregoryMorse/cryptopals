import SEAAtkinDivisorPrices
import SchoofBinaryPowerWork
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false
set_option Elab.async false

/-! The reached inner while loop: repeatedly divide by a fixed divisor
until its remainder is nonzero. Domain proofs are erased, with no extra
runtime guard. Every repeated remainder and division is retained. -/
namespace Cryptopals.SEAAtkinDivisorStrip

open SEAAtkinDivisorPrices

structure Report where
  residue : Nat
  divisions : Nat
  work : Nat

theorem quotient_positive (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value)
    (divides : divisor∣value) : 0<value/divisor :=
  Nat.div_pos (Nat.le_of_dvd positive divides) (by omega)

def compute (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) : Report :=
  if divisible : value%divisor=0 then
    let later := compute divisor (value/divisor) lower
      (quotient_positive divisor value lower positive (Nat.dvd_of_mod_eq_zero divisible))
    ⟨later.residue,later.divisions+1,checkCost value divisor+divideCost value divisor+later.work+2⟩
  else ⟨value,0,checkCost value divisor+2⟩
termination_by value
decreasing_by exact Nat.div_lt_self positive (by omega)

theorem basic (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    (compute divisor value lower positive).residue≤value ∧
      0<(compute divisor value lower positive).residue ∧ ¬divisor∣(compute divisor value lower positive).residue := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      rw [compute]
      split
      · rename_i divisible
        have later := ih (value/divisor) (Nat.div_lt_self positive (by omega))
          (quotient_positive divisor value lower positive (Nat.dvd_of_mod_eq_zero divisible))
        exact ⟨later.1.trans (Nat.div_le_self value divisor),later.2⟩
      · rename_i nondivisible
        exact ⟨Nat.le_refl _,positive,fun divides => nondivisible (Nat.mod_eq_zero_of_dvd divides)⟩

theorem factorization (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    value=divisor^(compute divisor value lower positive).divisions*(compute divisor value lower positive).residue := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      rw [compute]
      split
      · rename_i divisible
        have later := ih (value/divisor) (Nat.div_lt_self positive (by omega))
          (quotient_positive divisor value lower positive (Nat.dvd_of_mod_eq_zero divisible))
        have exactDivision := Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero divisible)
        dsimp only
        rw [pow_succ]
        nlinarith [Nat.mul_le_mul_left divisor later.le,Nat.mul_le_mul_left divisor later.ge]
      · simp only [pow_zero,one_mul]

theorem residue_dvd (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    (compute divisor value lower positive).residue∣value := by
  exact ⟨divisor^(compute divisor value lower positive).divisions,
    (factorization divisor value lower positive).trans (Nat.mul_comm _ _)⟩

theorem quotient_half (divisor value : Nat) (lower : 2≤divisor) : value/divisor≤value/2 := by
  apply (Nat.le_div_iff_mul_le Nat.zero_lt_two).mpr
  have product := Nat.div_mul_le_self value divisor
  nlinarith

theorem quotient_size (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    (value/divisor).size+1≤value.size := by
  have half := Nat.size_le_size (quotient_half divisor value lower)
  have size := SchoofBinaryPowerWork.size_half value (by omega)
  omega

theorem division_potential (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    (compute divisor value lower positive).divisions+(compute divisor value lower positive).residue.size≤value.size := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      rw [compute]
      split
      · rename_i divisible
        have later := ih (value/divisor) (Nat.div_lt_self positive (by omega))
          (quotient_positive divisor value lower positive (Nat.dvd_of_mod_eq_zero divisible))
        have size := quotient_size divisor value lower positive
        dsimp only
        omega
      · dsimp only; omega

theorem divisions_bound (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value) :
    (compute divisor value lower positive).divisions<value.size := by
  have potential := division_potential divisor value lower positive
  have residueSize := Nat.size_pos.mpr (basic divisor value lower positive).2.1
  omega

theorem complete_cost (divisor value bits : Nat) (lower : 2≤divisor) (positive : 0<value)
    (hd : divisor.size≤bits) (hv : value.size≤bits) :
    (compute divisor value lower positive).work≤((compute divisor value lower positive).divisions+1)*stripUnit bits := by
  induction value using Nat.strong_induction_on with
  | h value ih =>
      have check := check_cost value divisor bits hv hd
      rw [compute]
      split
      · rename_i divisible
        have division := divide_cost value divisor bits hv hd
        have later := ih (value/divisor) (Nat.div_lt_self positive (by omega))
          (quotient_positive divisor value lower positive (Nat.dvd_of_mod_eq_zero divisible))
          ((Nat.size_le_size (Nat.div_le_self value divisor)).trans hv)
        dsimp only
        have expand : ∀ k : Nat,(k+1+1)*stripUnit bits=(k+1)*stripUnit bits+stripUnit bits := by
          intro k
          rw [Nat.add_mul,Nat.one_mul]
        rw [expand]
        have localBound : checkCost value divisor+divideCost value divisor+2≤stripUnit bits := by
          unfold stripUnit
          omega
        omega
      · dsimp only
        simp only [Nat.zero_add,Nat.one_mul]
        unfold stripUnit
        omega

theorem prime_split (divisor value : Nat) (lower : 2≤divisor) (positive : 0<value)
    (prime : divisor.Prime) (divides : divisor∣value) (q : Nat) (qPrime : q.Prime) :
    q∣value ↔ q=divisor ∨ q∣(compute divisor value lower positive).residue := by
  constructor
  · intro member
    rw [factorization divisor value lower positive] at member
    rcases qPrime.dvd_mul.mp member with power | residual
    · exact Or.inl ((Nat.prime_dvd_prime_iff_eq qPrime prime).mp (qPrime.dvd_of_dvd_pow power))
    · exact Or.inr residual
  · rintro (same | residual)
    · simpa only [same] using divides
    · exact residual.trans (residue_dvd divisor value lower positive)

end Cryptopals.SEAAtkinDivisorStrip
