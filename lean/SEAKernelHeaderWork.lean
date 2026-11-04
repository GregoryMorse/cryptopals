import SEAEtaLevelWork
import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! The kernel constructor's actual short-circuit header in both hosts.
It uses the existing manual trial-divisor program, not a primality oracle.
Python checks the field bound first; C# performs its level/trial checks
first. Rejected headers retain exactly their reached prefix prices. -/
namespace Cryptopals.SEAKernelHeaderWork

open SchoofCrtStepWork

structure Report where
  accepted : Bool
  work : Nat

def trial (csharp : Bool) (n : Nat) : Report :=
  if two : 2 ≤ n then
    let done := SEAEtaLevelWork.compute csharp n 2 (by omega)
    ⟨done.value.accepted,charge n 2+done.work+3⟩
  else ⟨false,charge n 2+3⟩

def finish (p ell beforeWork : Nat) : Report :=
  let remainder : Nat := p%ell
  ⟨decide (remainder≠0),beforeWork+charge p ell+charge remainder 0+8⟩

def compute (csharp : Bool) (p ell : Nat) : Report :=
  if csharp then
    if ell<3 then ⟨false,charge ell 3+3⟩ else
      let tested := trial csharp ell
      if tested.accepted then
        if p ≤ 3 then ⟨false,charge ell 3+tested.work+charge p 3+7⟩
        else finish p ell (charge ell 3+tested.work+charge p 3+7)
      else ⟨false,charge ell 3+tested.work+4⟩
  else
    if p ≤ 3 then ⟨false,charge p 3+3⟩ else
      if ell<3 then ⟨false,charge p 3+charge ell 3+6⟩ else
        let tested := trial csharp ell
        if tested.accepted then finish p ell (charge p 3+charge ell 3+tested.work+7)
        else ⟨false,charge p 3+charge ell 3+tested.work+7⟩

def bits (p ell : Nat) : Nat := p.size+ell.size+3

def budget (p ell : Nat) : Nat := SEAEtaLevelWork.budget ell+4*(2*bits p ell+1)^2+32

attribute [local irreducible] SEAEtaLevelWork.budget

theorem trial_value (csharp : Bool) (n : Nat) : (trial csharp n).accepted=SEAEtaLevelTrial.trial csharp n := by
  unfold trial SEAEtaLevelTrial.trial
  by_cases two : 2 ≤ n
  · rw [dite_eq_left two,ite_eq_left two]
    exact congrArg SEAEtaLevelTrial.Report.accepted (SEAEtaLevelWork.value_exact csharp n 2 (by omega))
  · rw [dite_eq_right two,ite_eq_right two]

theorem trial_accepts_iff (csharp : Bool) (n : Nat) : (trial csharp n).accepted=true ↔ n.Prime := by
  rw [trial_value,SEAEtaLevelTrial.trial_prime_iff]

theorem trial_work (csharp : Bool) (n : Nat) : (trial csharp n).work=SEAEtaLevelWork.trialWork csharp n := by
  unfold trial SEAEtaLevelWork.trialWork
  by_cases two : 2 ≤ n
  · rw [dite_eq_left two,ite_eq_left two]
    dsimp only
    rw [SEAEtaLevelWork.work_exact]
    omega
  · rw [dite_eq_right two,ite_eq_right two]

theorem trial_cost (csharp : Bool) (n : Nat) : (trial csharp n).work ≤ SEAEtaLevelWork.budget n := by
  rw [trial_work]
  exact SEAEtaLevelWork.complete_trial_cost csharp n

attribute [local irreducible] trial

theorem accepted_iff (csharp : Bool) (p ell : Nat) :
    (compute csharp p ell).accepted=true ↔ 3<p ∧ 3 ≤ ell ∧ ell.Prime ∧ p%ell≠0 := by
  have tested := trial_accepts_iff csharp ell
  cases csharp with
  | false =>
    simp only [compute,finish,Bool.false_eq_true,ite_false]
    by_cases hp : p ≤ 3
    · rw [ite_eq_left hp]; simp_all
    · rw [ite_eq_right hp]
      by_cases he : ell<3
      · rw [ite_eq_left he]; simp_all
      · rw [ite_eq_right he]
        by_cases ht : (trial false ell).accepted=true
        · rw [ite_eq_left ht]; simp_all
        · rw [ite_eq_right ht]; simp_all
  | true =>
    simp only [compute,finish,ite_true]
    by_cases he : ell<3
    · rw [ite_eq_left he]; simp_all
    · rw [ite_eq_right he]
      by_cases ht : (trial true ell).accepted=true
      · rw [ite_eq_left ht]
        by_cases hp : p ≤ 3
        · rw [ite_eq_left hp]; simp_all
        · rw [ite_eq_right hp]; simp_all
      · rw [ite_eq_right ht]; simp_all

theorem complete_cost (csharp : Bool) (p ell : Nat) : (compute csharp p ell).work ≤ budget p ell := by
  have tested := trial_cost csharp ell
  have field := charge_bound p 3 (bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega) (by change 2 ≤ bits p ell; unfold bits; omega)
  have level := charge_bound ell 3 (bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega) (by change 2 ≤ bits p ell; unfold bits; omega)
  have division := charge_bound p ell (bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega) (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have remainder := charge_bound (p%ell : Nat) 0 (bits p ell)
    (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (Nat.mod_le p ell); unfold bits; omega) (by simp)
  cases csharp with
  | false =>
    simp only [compute,finish,Bool.false_eq_true,ite_false]
    by_cases hp : p ≤ 3
    · rw [ite_eq_left hp]; dsimp only; unfold budget; omega
    · rw [ite_eq_right hp]
      by_cases he : ell<3
      · rw [ite_eq_left he]; dsimp only; unfold budget; omega
      · rw [ite_eq_right he]
        by_cases ht : (trial false ell).accepted=true
        · rw [ite_eq_left ht]; dsimp only; unfold budget; omega
        · rw [ite_eq_right ht]; dsimp only; unfold budget; omega
  | true =>
    simp only [compute,finish,ite_true]
    by_cases he : ell<3
    · rw [ite_eq_left he]; dsimp only; unfold budget; omega
    · rw [ite_eq_right he]
      by_cases ht : (trial true ell).accepted=true
      · rw [ite_eq_left ht]
        by_cases hp : p ≤ 3
        · rw [ite_eq_left hp]; dsimp only; unfold budget; omega
        · rw [ite_eq_right hp]; dsimp only; unfold budget; omega
      · rw [ite_eq_right ht]; dsimp only; unfold budget; omega

theorem accepts_valid (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (level : 3 ≤ ell) (prime : ell.Prime) (distinct : ell≠p) : (compute csharp p ell).accepted=true := by
  apply (accepted_iff csharp p ell).mpr
  refine ⟨field,level,prime,?_⟩
  intro zero
  exact distinct ((Nat.prime_dvd_prime_iff_eq prime (Fact.out : Nat.Prime p)).mp (Nat.dvd_of_mod_eq_zero zero))

theorem host_value_agreement (p ell : Nat) : (compute false p ell).accepted=(compute true p ell).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

end Cryptopals.SEAKernelHeaderWork
