import SchoofCrtStepWork
import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Data.Nat.Sqrt

set_option autoImplicit false

/-! The increasing manual trial-divisor loop at the eta entry boundary.
Python's product guard and C#'s division guard have identical mathematical
domains. The first factor, exact prefixes and finite counts are derived;
no accepted primality test or sampled certificate is a premise. -/
namespace Cryptopals.SEAEtaLevelTrial

def active (csharp : Bool) (n d : Nat) : Prop :=
  if csharp then d ≤ n/d else d*d ≤ n

instance (csharp : Bool) (n d : Nat) : Decidable (active csharp n d) := by
  unfold active
  infer_instance

theorem active_iff (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    active csharp n d ↔ d*d ≤ n := by
  cases csharp
  · rfl
  · exact Nat.le_div_iff_mul_le (by omega)

theorem active_root (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    active csharp n d ↔ d ≤ n.sqrt :=
  (active_iff csharp n d two).trans Nat.le_sqrt.symm

theorem active_strict (csharp : Bool) (n d : Nat) (two : 2 ≤ d)
    (entered : active csharp n d) : d < n := by
  have square := (active_iff csharp n d two).mp entered
  nlinarith

structure Report where
  accepted : Bool
  failure : Option Nat
  tests : Nat
  checks : Nat

def loop (csharp : Bool) (n d : Nat) (two : 2 ≤ d) : Report :=
  if entered : active csharp n d then
    if n%d=0 then ⟨false,some d,1,1⟩
    else
      let later := loop csharp n (d+1) (by omega)
      ⟨later.accepted,later.failure,later.tests+1,later.checks+1⟩
  else ⟨true,none,0,1⟩
termination_by n-d
decreasing_by have := active_strict csharp n d two entered; omega

theorem accepted_iff (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (loop csharp n d two).accepted=true ↔
      ∀ k,d ≤ k → k*k ≤ n → n%k ≠ 0 := by
  fun_induction loop csharp n d two with
  | case1 d two entered zero =>
      dsimp only
      constructor
      · intro impossible; cases impossible
      · intro all
        exact (all d (le_refl _) ((active_iff csharp n d two).mp entered) zero).elim
  | case2 d two entered nonzero later ih =>
      dsimp only [later] at *
      rw [ih]
      constructor
      · intro all k lower square
        by_cases same : k=d
        · simpa only [same] using nonzero
        · exact all k (by omega) square
      · intro all k lower square
        exact all k (by omega) square
  | case3 d two stopped =>
      dsimp only
      constructor
      · intro _ k lower square
        have bound := mt (active_iff csharp n d two).mpr stopped
        have scaled := Nat.mul_self_le_mul_self lower
        omega
      · intro _; rfl

theorem failure_none_iff (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (loop csharp n d two).failure=none ↔ (loop csharp n d two).accepted=true := by
  fun_induction loop csharp n d two with
  | case1 => simp only [reduceCtorEq,Bool.false_eq_true]
  | case2 d two entered nonzero later ih => exact ih
  | case3 => simp only

theorem failure_first (csharp : Bool) (n d bad : Nat) (two : 2 ≤ d)
    (failed : (loop csharp n d two).failure=some bad) :
    d ≤ bad ∧ bad*bad ≤ n ∧ n%bad=0 ∧
      (∀ k,d ≤ k → k < bad → n%k ≠ 0) ∧
      (loop csharp n d two).tests=bad-d+1 := by
  fun_induction loop csharp n d two with
  | case1 d two entered zero =>
      have same : d=bad := Option.some.inj failed
      subst bad
      exact ⟨le_refl _,(active_iff csharp n d two).mp entered,zero,
        fun k lower before => by omega,by dsimp only; omega⟩
  | case2 d two entered nonzero later ih =>
      obtain ⟨lower,square,zero,previous,count⟩ := ih failed
      refine ⟨by omega,square,zero,?_,?_⟩
      · intro k lowerK before
        by_cases same : k=d
        · simpa only [same] using nonzero
        · exact previous k (by omega) before
      · dsimp only [later] at *
        omega
  | case3 => cases failed

theorem tests_bound (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (loop csharp n d two).tests ≤ n.sqrt+1-d := by
  fun_induction loop csharp n d two with
  | case1 d two entered zero =>
      have bound := (active_root csharp n d two).mp entered
      dsimp only
      omega
  | case2 d two entered nonzero later ih =>
      have bound := (active_root csharp n d two).mp entered
      dsimp only [later] at *
      omega
  | case3 => dsimp only; omega

theorem checks_bound (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (loop csharp n d two).checks ≤ n.sqrt+1-d+1 := by
  fun_induction loop csharp n d two with
  | case1 => dsimp only; omega
  | case2 d two entered nonzero later ih =>
      have bound := (active_root csharp n d two).mp entered
      dsimp only [later] at *
      omega
  | case3 => dsimp only; omega

theorem checks_exact (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (loop csharp n d two).checks=(loop csharp n d two).tests+
      (if (loop csharp n d two).failure=none then 1 else 0) := by
  fun_induction loop csharp n d two with
  | case1 => rfl
  | case2 d two entered nonzero later ih =>
      dsimp only [later] at *
      omega
  | case3 => rfl

theorem successful_tests (csharp : Bool) (n d : Nat) (two : 2 ≤ d)
    (accepted : (loop csharp n d two).accepted=true) :
    (loop csharp n d two).tests=n.sqrt+1-d := by
  fun_induction loop csharp n d two with
  | case1 => cases accepted
  | case2 d two entered nonzero later ih =>
      have bound := (active_root csharp n d two).mp entered
      have laterCount := ih accepted
      dsimp only [later] at *
      omega
  | case3 d two stopped =>
      have bound := mt (active_root csharp n d two).mpr stopped
      dsimp only
      omega

def trial (csharp : Bool) (n : Nat) : Bool :=
  if 2 ≤ n then (loop csharp n 2 (by omega)).accepted else false

theorem trial_prime_iff (csharp : Bool) (n : Nat) : trial csharp n=true ↔ n.Prime := by
  by_cases lower : 2 ≤ n
  · simp only [trial,lower,ite_true]
    rw [accepted_iff,Nat.prime_def_le_sqrt]
    constructor
    · intro all
      exact ⟨lower,fun k two root divides =>
        all k two (Nat.le_sqrt.mp root) (Nat.mod_eq_zero_of_dvd divides)⟩
    · rintro ⟨_,all⟩ k two square zero
      exact all k two (Nat.le_sqrt.mpr square) (Nat.dvd_of_mod_eq_zero zero)
  · simp only [trial,lower,ite_false,Bool.false_eq_true]
    constructor
    · intro impossible; cases impossible
    · intro prime; exact lower prime.two_le

theorem host_value_agreement (left right : Bool) (n : Nat) : trial left n=trial right n := by
  apply Bool.eq_iff_iff.mpr
  rw [trial_prime_iff,trial_prime_iff]

end Cryptopals.SEAEtaLevelTrial
