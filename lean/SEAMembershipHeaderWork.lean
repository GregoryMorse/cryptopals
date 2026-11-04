import SEAKernelHeaderWork

set_option autoImplicit false
set_option Elab.async false

/-! Membership repeats auxiliary validation after the signed scan. Both
hosts test the field first here, unlike the C# kernel-constructor header.
The primality trial remains the already proved manual host loop. -/
namespace Cryptopals.SEAMembershipHeaderWork

open SchoofCrtStepWork

def compute (csharp : Bool) (p ell : Nat) : SEAKernelHeaderWork.Report :=
  if p ≤ 3 then ⟨false,charge p 3+3⟩ else
    if ell<3 then ⟨false,charge p 3+charge ell 3+6⟩ else
      let tested := SEAKernelHeaderWork.trial csharp ell
      if tested.accepted then
        SEAKernelHeaderWork.finish p ell (charge p 3+charge ell 3+tested.work+7)
      else ⟨false,charge p 3+charge ell 3+tested.work+7⟩

attribute [local irreducible] SEAKernelHeaderWork.trial SEAEtaLevelWork.budget

theorem accepted_iff (csharp : Bool) (p ell : Nat) :
    (compute csharp p ell).accepted=true ↔ 3<p ∧ 3 ≤ ell ∧ ell.Prime ∧ p%ell≠0 := by
  have tested := SEAKernelHeaderWork.trial_accepts_iff csharp ell
  unfold compute SEAKernelHeaderWork.finish
  by_cases field : p ≤ 3
  · rw [ite_eq_left field]; simp_all
  · rw [ite_eq_right field]
    by_cases level : ell<3
    · rw [ite_eq_left level]; simp_all
    · rw [ite_eq_right level]
      by_cases prime : (SEAKernelHeaderWork.trial csharp ell).accepted=true
      · rw [ite_eq_left prime]; simp_all
      · rw [ite_eq_right prime]; simp_all

theorem complete_cost (csharp : Bool) (p ell : Nat) :
    (compute csharp p ell).work ≤ SEAKernelHeaderWork.budget p ell := by
  have tested := SEAKernelHeaderWork.trial_cost csharp ell
  have field := charge_bound p 3 (SEAKernelHeaderWork.bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold SEAKernelHeaderWork.bits; omega)
    (by change 2 ≤ SEAKernelHeaderWork.bits p ell; unfold SEAKernelHeaderWork.bits; omega)
  have level := charge_bound ell 3 (SEAKernelHeaderWork.bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold SEAKernelHeaderWork.bits; omega)
    (by change 2 ≤ SEAKernelHeaderWork.bits p ell; unfold SEAKernelHeaderWork.bits; omega)
  have division := charge_bound p ell (SEAKernelHeaderWork.bits p ell)
    (by simp only [Int.natAbs_natCast]; unfold SEAKernelHeaderWork.bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold SEAKernelHeaderWork.bits; omega)
  have remainder := charge_bound (p%ell : Nat) 0 (SEAKernelHeaderWork.bits p ell)
    (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (Nat.mod_le p ell); unfold SEAKernelHeaderWork.bits; omega)
    (by simp)
  unfold compute SEAKernelHeaderWork.finish
  by_cases smallField : p ≤ 3
  · rw [ite_eq_left smallField]; dsimp only; unfold SEAKernelHeaderWork.budget; omega
  · rw [ite_eq_right smallField]
    by_cases smallLevel : ell<3
    · rw [ite_eq_left smallLevel]; dsimp only; unfold SEAKernelHeaderWork.budget; omega
    · rw [ite_eq_right smallLevel]
      by_cases prime : (SEAKernelHeaderWork.trial csharp ell).accepted=true
      · rw [ite_eq_left prime]; dsimp only; unfold SEAKernelHeaderWork.budget; omega
      · rw [ite_eq_right prime]; dsimp only; unfold SEAKernelHeaderWork.budget; omega

theorem accepted_odd (csharp : Bool) (p ell : Nat) (accepted : (compute csharp p ell).accepted=true) :
    0<ell ∧ ell%2=1 := by
  have valid := (accepted_iff csharp p ell).mp accepted
  have odd := valid.2.2.1.eq_two_or_odd.resolve_left (by omega)
  exact ⟨by omega,odd⟩

theorem accepted_prime_to_field (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (accepted : (compute csharp p ell).accepted=true) : (ell : ZMod p)≠0 := by
  have valid := (accepted_iff csharp p ell).mp accepted
  intro zero
  have divides := (CharP.cast_eq_zero_iff (ZMod p) p ell).mp zero
  have same := (Nat.prime_dvd_prime_iff_eq (Fact.out : Nat.Prime p) valid.2.2.1).mp divides
  exact valid.2.2.2 (by rw [← same]; exact Nat.mod_self p)

theorem accepts_valid (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (level : 3 ≤ ell) (prime : ell.Prime) (distinct : ell≠p) : (compute csharp p ell).accepted=true := by
  apply (accepted_iff csharp p ell).mpr
  refine ⟨field,level,prime,?_⟩
  intro zero
  exact distinct ((Nat.prime_dvd_prime_iff_eq prime (Fact.out : Nat.Prime p)).mp (Nat.dvd_of_mod_eq_zero zero))

theorem field_rejection_prefix (csharp : Bool) (p ell : Nat) (small : p ≤ 3) :
    compute csharp p ell=⟨false,charge p 3+3⟩ := by
  simp only [compute,ite_eq_left small]

theorem level_rejection_prefix (csharp : Bool) (p ell : Nat) (field : 3<p) (small : ell<3) :
    compute csharp p ell=⟨false,charge p 3+charge ell 3+6⟩ := by
  simp only [compute,ite_eq_right (by omega : ¬ p ≤ 3),ite_eq_left small]

theorem host_value_agreement (p ell : Nat) : (compute false p ell).accepted=(compute true p ell).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

end Cryptopals.SEAMembershipHeaderWork
