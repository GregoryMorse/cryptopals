import SEAFieldPowerWork
import SEATonelliParameters59

set_option autoImplicit false

/-! Bit work of the literal repeated-halving initialization. The counter
starts at zero in the host program; a general initial counter is retained
so that every reached counter is bounded, not just the final answer. -/
namespace Cryptopals.SEATonelliHalvingWork

open SchoofCrtStepWork SEATonelliParameters59

theorem size_le_value (n : Nat) : n.size ≤ n := by
  apply Nat.size_le.mpr
  exact Nat.lt_two_pow_self

theorem half_size_decreases (n : Nat) (positive : 0 < n) :
    (n/2).size+1 ≤ n.size := by
  have bitsPositive := Nat.size_pos.mpr positive
  have upper := Nat.lt_size_self n
  have power : 2^n.size=2^(n.size-1)*2 := by
    calc
      2^n.size = 2^((n.size-1)+1) := by congr 1; omega
      _ = 2^(n.size-1)*2 := pow_succ _ _
  rw [power] at upper
  have half : n/2 < 2^(n.size-1) := by omega
  have bounded := Nat.size_le.mpr half
  omega

def steps (n : Nat) : Nat :=
  if zero : n=0 then 0
  else if n%2=0 then steps (n/2)+1 else 0
termination_by n
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem steps_eq_split (n : Nat) : steps n=(splitTwos n).2 := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    rw [steps,splitTwos]
    split
    · rfl
    next nonzero =>
      split
      · dsimp only
        rw [ih (n/2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))]
      · rfl

theorem steps_bounded (n : Nat) : steps n ≤ n.size := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    rw [steps]
    split
    · omega
    next nonzero =>
      split
      · have small := Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide : 1 < 2)
        have later := ih (n/2) small
        have height := half_size_decreases n (Nat.pos_of_ne_zero nonzero)
        omega
      · omega

theorem split_exponent_bounded (n : Nat) : (splitTwos n).2 ≤ n.size := by
  rw [← steps_eq_split]
  exact steps_bounded n

theorem split_odd_bounded (n : Nat) : (splitTwos n).1 ≤ n := by
  by_cases zero : n=0
  · subst n; simp [splitTwos]
  · obtain ⟨factorization,_,_⟩ := split_twos_spec n (Nat.pos_of_ne_zero zero)
    calc
      (splitTwos n).1 ≤ (splitTwos n).1*2^(splitTwos n).2 :=
        Nat.le_mul_of_pos_right _ (by positivity)
      _ = n := factorization.symm

/-- Five arithmetic/comparison charges, plus binding and branch controls.
The terminal row is paid too; the zero check is a conservative extra guard. -/
def rowCost (n counter : Nat) : Nat :=
  charge n 0 + charge n 2 + charge (n%2 : Nat) 0 + charge n 2 + charge counter 1 + 6

def rowBudget (bits : Nat) : Nat := 5*(2*bits+1)^2+6

theorem row_cost (n counter bits : Nat) (large : 2 ≤ bits)
    (hn : n.size ≤ bits) (hc : counter.size ≤ bits) :
    rowCost n counter ≤ rowBudget bits := by
  have zero : (0 : Int).natAbs.size ≤ bits := by simp
  have one : (1 : Int).natAbs.size ≤ bits := by change 1 ≤ bits; omega
  have two : (2 : Int).natAbs.size ≤ bits := by change 2 ≤ bits; exact large
  have modSize : ((n%2 : Nat) : Int).natAbs.size ≤ bits := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size (by omega : n%2 ≤ 1)).trans (by change 1 ≤ bits; omega)
  have first := charge_bound n 0 bits (by simpa using hn) zero
  have second := charge_bound n 2 bits (by simpa using hn) two
  have third := charge_bound (n%2 : Nat) 0 bits modSize zero
  have fourth := charge_bound counter 1 bits (by simpa using hc) one
  unfold rowCost rowBudget
  omega

def cost (n counter : Nat) : Nat :=
  rowCost n counter + if zero : n=0 then 0
    else if n%2=0 then cost (n/2) (counter+1) else 0
termination_by n
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem complete_cost (n counter limit bits : Nat) (large : 2 ≤ bits)
    (hn : n.size ≤ bits) (limitBits : limit.size ≤ bits)
    (fits : counter+steps n ≤ limit) :
    cost n counter ≤ (steps n+1)*rowBudget bits := by
  induction n using Nat.strong_induction_on generalizing counter with
  | h n ih =>
    have counterBits : counter.size ≤ bits :=
      (Nat.size_le_size (by omega : counter ≤ limit)).trans limitBits
    have here := row_cost n counter bits large hn counterBits
    rw [cost,steps]
    split
    · simpa only [Nat.add_zero,Nat.zero_add,Nat.one_mul] using here
    next nonzero =>
      split
      next even =>
        have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide : 1 < 2)
        have laterHeight := (Nat.size_le_size (Nat.div_le_self n 2)).trans hn
        have laterFits : counter+1+steps (n/2) ≤ limit := by
          have stepEq : steps n=steps (n/2)+1 := by
            rw [steps,dite_eq_right nonzero,ite_eq_left even]
          rw [stepEq] at fits
          omega
        have later := ih (n/2) smaller (counter+1) laterHeight laterFits
        simp only [Nat.add_mul,Nat.one_mul] at later ⊢
        omega
      · simpa only [Nat.add_zero,Nat.zero_add,Nat.one_mul] using here

theorem initialization_cost (n bits : Nat) (large : 2 ≤ bits) (bounded : n.size ≤ bits) :
    cost n 0 ≤ (bits+1)*rowBudget bits := by
  have result := complete_cost n 0 bits bits large bounded (size_le_value bits)
    (by simpa only [Nat.zero_add] using (steps_bounded n).trans bounded)
  exact result.trans (Nat.mul_le_mul_right _ (by have := steps_bounded n; omega))

end Cryptopals.SEATonelliHalvingWork
