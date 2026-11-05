import SEAKernelHeaderWork
import SEAAtkinCandidateDiscriminantWork

set_option autoImplicit false
set_option Elab.async false

/-! Actual candidate-function argument validation: minimum auxiliary,
manual primality, raw signed determinant remainder, then the proposed
order bound and divisibility. The later canonical normalization is a
separate executed operation, not substituted for this remainder test. -/
namespace Cryptopals.SEAAtkinCandidateHeaderWork

open SchoofCrtStepWork

def remainder (host : Bool) (ell : Nat) (determinant : Int) : Int :=
  if host then determinant.tmod (ell : Int) else determinant%(ell : Int)

def determinantCost (host : Bool) (ell : Nat) (determinant : Int) : Nat :=
  charge determinant (ell : Int)+charge (remainder host ell determinant) 0+4

structure Report where
  accepted : Bool
  work : Nat

def compute (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) : Report :=
  if ell<3 then ⟨false,charge (ell : Int) 3+3⟩ else
    let tested := SEAKernelHeaderWork.trial host ell
    if tested.accepted then
      let before := charge (ell : Int) 3+3+tested.work+determinantCost host ell determinant+4
      if remainder host ell determinant=0 then ⟨false,before+2⟩ else
        if order<2 then ⟨false,before+charge (order : Int) 2+3⟩ else
          ⟨decide ((ell+1)%order=0),before+charge (order : Int) 2+charge (ell : Int) 1+
            charge ((ell+1 : Nat) : Int) (order : Int)+charge (((ell+1)%order : Nat) : Int) 0+9⟩
    else ⟨false,charge (ell : Int) 3+3+tested.work+3⟩

def Valid (ell : Nat) (determinant : Int) (order : Nat) : Prop :=
  3≤ell ∧ ell.Prime ∧ determinant%(ell : Int)≠0 ∧ 2≤order ∧ (ell+1)%order=0

def height (ell order : Nat) (determinant : Int) : Nat := ell.size+(ell+1).size+order.size+determinant.natAbs.size+4
def budget (ell order : Nat) (determinant : Int) : Nat :=
  SEAEtaLevelWork.budget ell+7*(2*height ell order determinant+1)^2+40

attribute [local irreducible] SEAKernelHeaderWork.trial SEAEtaLevelWork.budget

theorem remainder_zero (host : Bool) (ell : Nat) (determinant : Int) :
    remainder host ell determinant=0 ↔ determinant%(ell : Int)=0 := by
  cases host with
  | false => rfl
  | true => exact SubgroupCrt57.remainder_zero_agrees determinant ell

theorem remainder_bits (host : Bool) (ell : Nat) (positive : 0<ell) (determinant : Int) :
    (remainder host ell determinant).natAbs.size≤ell.size := by
  cases host with
  | false => exact SEAFieldScalarWork.normalize_bits false ell positive determinant
  | true => exact SEASeriesReductionWork.signed_remainder_bits determinant ell positive

theorem accepted_iff (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).accepted=true ↔ Valid ell determinant order := by
  have primality := SEAKernelHeaderWork.trial_accepts_iff host ell
  have rem := remainder_zero host ell determinant
  unfold compute Valid
  by_cases small : ell<3
  · rw [ite_eq_left small]
    simp only [Bool.false_eq_true,false_iff]
    rintro ⟨large,_,_,_,_⟩
    omega
  · rw [ite_eq_right small]
    dsimp only
    by_cases prime : (SEAKernelHeaderWork.trial host ell).accepted=true
    · rw [ite_eq_left prime]
      by_cases zero : remainder host ell determinant=0
      · rw [ite_eq_left zero]
        simp only [Bool.false_eq_true,false_iff]
        rintro ⟨_,_,nonzero,_,_⟩
        exact nonzero (rem.mp zero)
      · rw [ite_eq_right zero]
        by_cases lower : order<2
        · rw [ite_eq_left lower]
          simp only [Bool.false_eq_true,false_iff]
          rintro ⟨_,_,_,largeOrder,_⟩
          omega
        · rw [ite_eq_right lower]
          simp only [decide_eq_true_eq]
          exact ⟨fun divides => ⟨by omega,primality.mp prime,fun h => zero (rem.mpr h),by omega,divides⟩,
            fun valid => valid.2.2.2.2⟩
    · rw [ite_eq_right prime]
      simp only [Bool.false_eq_true,false_iff]
      rintro ⟨_,p,_,_,_⟩
      exact prime (primality.mpr p)

theorem complete_cost (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).work≤budget ell order determinant := by
  let h := height ell order determinant
  have hb : (ell : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h height; omega
  have ho : (order : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h height; omega
  have hn : (((ell+1 : Nat) : Int)).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h height; omega
  have hd : determinant.natAbs.size≤h := by unfold h height; omega
  have hz : (0 : Int).natAbs.size≤h := by simp
  have h1 : (1 : Int).natAbs.size≤h := by change 1≤h; unfold h height; omega
  have h2 : (2 : Int).natAbs.size≤h := by change 2≤h; unfold h height; omega
  have h3 : (3 : Int).natAbs.size≤h := by change 2≤h; unfold h height; omega
  have level := charge_bound (ell : Int) 3 h hb h3
  have prime := SEAKernelHeaderWork.trial_cost host ell
  have orderTest := charge_bound (order : Int) 2 h ho h2
  have increment := charge_bound (ell : Int) 1 h hb h1
  have division := charge_bound ((ell+1 : Nat) : Int) (order : Int) h hn ho
  have nextRemainder : (((ell+1)%order : Nat) : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size (Nat.mod_le (ell+1) order)).trans (by unfold h height; omega)
  have orderRemainder := charge_bound (((ell+1)%order : Nat) : Int) 0 h nextRemainder hz
  have detDivision := charge_bound determinant (ell : Int) h hd hb
  unfold compute
  split
  · dsimp only
    unfold budget
    change _≤SEAEtaLevelWork.budget ell+7*(2*h+1)^2+40
    omega
  · rename_i large
    have remBits : (remainder host ell determinant).natAbs.size≤h :=
      (remainder_bits host ell (by omega) determinant).trans (by unfold h height; omega)
    have detRemainder := charge_bound (remainder host ell determinant) 0 h remBits hz
    dsimp only
    split
    · unfold determinantCost
      split_ifs <;> dsimp only <;> unfold budget <;> change _≤SEAEtaLevelWork.budget ell+7*(2*h+1)^2+40 <;> omega
    · dsimp only
      unfold budget
      change _≤SEAEtaLevelWork.budget ell+7*(2*h+1)^2+40
      omega

theorem host_agreement (ell : Nat) (determinant : Int) (order : Nat) :
    (compute false ell determinant order).accepted=(compute true ell determinant order).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

theorem accepted_order_bound (host : Bool) (ell : Nat) (determinant : Int) (order : Nat)
    (accepted : (compute host ell determinant order).accepted=true) : 2≤order ∧ order≤ell+1 := by
  have valid := (accepted_iff host ell determinant order).mp accepted
  exact ⟨valid.2.2.2.1,Nat.le_of_dvd (by omega) (Nat.dvd_of_mod_eq_zero valid.2.2.2.2)⟩

end Cryptopals.SEAAtkinCandidateHeaderWork
