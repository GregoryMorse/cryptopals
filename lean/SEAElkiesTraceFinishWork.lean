import SEAFieldInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal parent finish: one fresh inverse modulo ell, the raw product
p*inverse, raw addition of the signed eigenvalue representative, and final
normalization. Failure retains its attempted inverse work. -/
namespace Cryptopals.SEAElkiesTraceFinishWork

open SchoofCrtStepWork SEAFieldScalarWork

structure Report where
  value : Option Nat
  work : Nat

def rawBits (p ell : Nat) : Nat := p.size+ell.size+2

def unitBudget (p ell : Nat) : Nat := (2*rawBits p ell+1)^2

def compute (csharp : Bool) (p ell eigenvalue : Nat) : Report :=
  let inverse := SEAFieldInverseWork.compute csharp ell eigenvalue
  match inverse.value with
  | none => ⟨none,inverse.work+1⟩
  | some reciprocal =>
      let product := (p : Int)*reciprocal
      let raw := (eigenvalue : Int)+product
      let reduced := normalize csharp ell raw
      ⟨some reduced.toNat,inverse.work+charge p reciprocal+charge eigenvalue product+
        normalizeCost csharp ell raw+charge reduced 0+6⟩

def budget (p ell : Nat) : Nat :=
  SEAFieldInverseWork.budget ell ell.size+3*unitBudget p ell+normalizeBudget ell (rawBits p ell)+6

attribute [local irreducible] SEAFieldInverseWork.compute

theorem complete_cost (csharp : Bool) (p ell eigenvalue : Nat) (positive : 0<ell) (bounded : eigenvalue<ell) :
    (compute csharp p ell eigenvalue).work≤budget p ell := by
  have eigenBits : (eigenvalue : Int).natAbs.size≤ell.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size bounded.le
  have inverseWork := SEAFieldInverseWork.complete_cost csharp ell ell.size eigenvalue eigenBits
  unfold compute
  dsimp only
  cases found : (SEAFieldInverseWork.compute csharp ell eigenvalue).value with
  | none => dsimp only; unfold budget; omega
  | some reciprocal =>
      have reciprocalBits := SEAFieldInverseWork.returned_bits csharp ell eigenvalue reciprocal found
      have productBits := signed_product_bits (p : Int) reciprocal p.size ell.size (by simp) reciprocalBits
      have sumBits := SEAFieldScalarWork.sum_bits (eigenvalue : Int) ((p : Int)*reciprocal) (p.size+ell.size)
        (eigenBits.trans (by omega)) productBits
      have reduced := normalize_complete_cost csharp ell (rawBits p ell) positive
        ((eigenvalue : Int)+(p : Int)*reciprocal) (sumBits.trans (by unfold rawBits; omega))
      have first := charge_bound (p : Int) reciprocal (rawBits p ell)
        (by simp only [Int.natAbs_natCast]; unfold rawBits; omega) (reciprocalBits.trans (by unfold rawBits; omega))
      have second := charge_bound (eigenvalue : Int) ((p : Int)*reciprocal) (rawBits p ell)
        (eigenBits.trans (by unfold rawBits; omega)) (productBits.trans (by unfold rawBits; omega))
      have copied := charge_bound (normalize csharp ell ((eigenvalue : Int)+(p : Int)*reciprocal)) 0 (rawBits p ell)
        ((normalize_bits csharp ell positive _).trans (by unfold rawBits; omega)) (by simp)
      dsimp only
      unfold budget unitBudget
      omega

theorem returned_inputs (csharp : Bool) (p ell eigenvalue value : Nat)
    (returned : (compute csharp p ell eigenvalue).value=some value) :
    ∃ reciprocal,(SEAFieldInverseWork.compute csharp ell eigenvalue).value=some reciprocal ∧
      value=(normalize csharp ell ((eigenvalue : Int)+(p : Int)*reciprocal)).toNat := by
  unfold compute at returned
  dsimp only at returned
  cases found : (SEAFieldInverseWork.compute csharp ell eigenvalue).value with
  | none => rw [found] at returned; cases returned
  | some reciprocal =>
      rw [found] at returned
      exact ⟨reciprocal,rfl,(Option.some.inj returned).symm⟩

theorem returned_range (csharp : Bool) (p ell eigenvalue value : Nat) (positive : 0<ell)
    (returned : (compute csharp p ell eigenvalue).value=some value) : value<ell := by
  obtain ⟨reciprocal,_,actual⟩ := returned_inputs csharp p ell eigenvalue value returned
  have canonical := normalize_canonical csharp ell positive ((eigenvalue : Int)+(p : Int)*reciprocal)
  rw [actual]
  omega

theorem returned_field (csharp : Bool) (p ell eigenvalue value : Nat) [Fact (Nat.Prime ell)]
    (returned : (compute csharp p ell eigenvalue).value=some value) :
    (value : ZMod ell)=(eigenvalue : ZMod ell)+(p : ZMod ell)/(eigenvalue : ZMod ell) := by
  obtain ⟨reciprocal,inverse,actual⟩ := returned_inputs csharp p ell eigenvalue value returned
  have canonical := normalize_canonical csharp ell (Fact.out : Nat.Prime ell).pos ((eigenvalue : Int)+(p : Int)*reciprocal)
  have castNat := congrArg (fun n : Int => (n : ZMod ell)) (Int.toNat_of_nonneg canonical.1)
  simp only [Int.cast_natCast] at castNat
  rw [actual,castNat,normalize_field csharp ell (Fact.out : Nat.Prime ell).pos]
  simp only [Int.cast_add,Int.cast_mul,Int.cast_natCast]
  rw [SEAFieldInverseWork.returned_field_inverse csharp ell eigenvalue reciprocal inverse]
  simp only [Int.cast_natCast,div_eq_mul_inv]

theorem prime_nonzero_succeeds (csharp : Bool) (p ell eigenvalue : Nat) [Fact (Nat.Prime ell)]
    (nonzero : (eigenvalue : ZMod ell)≠0) : ∃ value,(compute csharp p ell eigenvalue).value=some value := by
  obtain ⟨reciprocal,inverse,_⟩ := SEAFieldInverseWork.prime_success csharp ell eigenvalue
    (by simpa only [Int.cast_natCast] using nonzero)
  refine ⟨(normalize csharp ell ((eigenvalue : Int)+(p : Int)*reciprocal)).toNat,?_⟩
  simp only [compute,inverse]

theorem zero_rejects (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime ell)] :
    (compute csharp p ell 0).value=none := by
  have rejected := SEAFieldInverseWork.prime_zero_rejects csharp ell 0 (by simp)
  simp only [compute,Nat.cast_zero,rejected]

theorem host_agreement (p ell eigenvalue : Nat) (positive : 0<ell) :
    (compute false p ell eigenvalue).value=(compute true p ell eigenvalue).value := by
  unfold compute
  dsimp only
  rw [SEAFieldInverseWork.host_agreement ell eigenvalue]
  cases (SEAFieldInverseWork.compute true ell eigenvalue).value with
  | none => rfl
  | some reciprocal =>
      dsimp only
      rw [normalization_host_agreement ell positive]

end Cryptopals.SEAElkiesTraceFinishWork
