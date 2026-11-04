import SEAVeluHeadWork
import SEAWorkResult

set_option autoImplicit false
set_option Elab.async false

/-! The public Vélu helper's actual field-size, length and normalized-monic
guard. Failed prefixes do not read/normalize coefficients after rejection.
The budget uses only the original kernel length and raw coefficient bound. -/
namespace Cryptopals.SEAVeluHeaderWork

open SchoofCrtStepWork SEAFieldScalarWork

def compute (csharp : Bool) (p : Nat) (kernel : List Int) : SEAWorkResult.Result Unit :=
  if p ≤ 3 then ⟨none,charge p 3+3⟩ else
    if kernel.length<2 then ⟨none,charge p 3+charge kernel.length 2+6⟩ else
      let incoming := kernel.getD (kernel.length-1) 0
      let leading := normalize csharp p incoming
      ⟨if leading=1 then some () else none,
        charge p 3+charge kernel.length 2+charge kernel.length 1+
          normalizeCost csharp p incoming+charge leading 1+11⟩

def controlBits (p length : Nat) : Nat := p.size+length.size+4

def budget (p coefficientBits length : Nat) : Nat :=
  normalizeBudget p coefficientBits+4*(2*controlBits p length+1)^2+16

theorem returned_iff (csharp : Bool) (p : Nat) (kernel : List Int) :
    (compute csharp p kernel).value=some () ↔
      3<p ∧ 2 ≤ kernel.length ∧ normalize csharp p (kernel.getD (kernel.length-1) 0)=1 := by
  unfold compute
  by_cases field : p ≤ 3
  · rw [ite_eq_left field]
    simp_all
  · rw [ite_eq_right field]
    by_cases short : kernel.length<2
    · rw [ite_eq_left short]
      simp_all
    · rw [ite_eq_right short]
      dsimp only
      by_cases monic : normalize csharp p (kernel.getD (kernel.length-1) 0)=1
      · rw [ite_eq_left monic]
        simp_all
        omega
      · rw [ite_eq_right monic]
        simp_all

theorem complete_cost (csharp : Bool) (p coefficientBits : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    (compute csharp p kernel).work ≤ budget p coefficientBits kernel.length := by
  have fieldCompare := charge_bound p 3 (controlBits p kernel.length)
    (by simp only [Int.natAbs_natCast]; unfold controlBits; omega)
    (by change 2 ≤ controlBits p kernel.length; unfold controlBits; omega)
  have lengthCompare := charge_bound kernel.length 2 (controlBits p kernel.length)
    (by simp only [Int.natAbs_natCast]; unfold controlBits; omega)
    (by change 2 ≤ controlBits p kernel.length; unfold controlBits; omega)
  have lengthSubtract := charge_bound kernel.length 1 (controlBits p kernel.length)
    (by simp only [Int.natAbs_natCast]; unfold controlBits; omega)
    (by change 1 ≤ controlBits p kernel.length; unfold controlBits; omega)
  dsimp only [compute]
  by_cases field : p ≤ 3
  · rw [ite_eq_left field]
    change charge p 3+3 ≤ _
    unfold budget
    omega
  · rw [ite_eq_right field]
    by_cases short : kernel.length<2
    · rw [ite_eq_left short]
      change charge p 3+charge kernel.length 2+6 ≤ _
      unfold budget
      omega
    · rw [ite_eq_right short]
      have positive : 0<p := by omega
      have norm := normalize_complete_cost csharp p coefficientBits positive (kernel.getD (kernel.length-1) 0)
        (SEAVeluHeadWork.lookup_bits kernel coefficientBits (kernel.length-1) bounded)
      have monic := charge_bound (normalize csharp p (kernel.getD (kernel.length-1) 0)) 1 (controlBits p kernel.length)
        ((normalize_bits csharp p positive _).trans (by unfold controlBits; omega))
        (by change 1 ≤ controlBits p kernel.length; unfold controlBits; omega)
      dsimp only
      unfold budget
      omega

theorem complete_bounded (csharp : Bool) (p coefficientBits : Nat) (kernel : List Int)
    (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    SEAWorkResult.Bounded (fun _ : Unit => 3<p ∧ 2 ≤ kernel.length) (budget p coefficientBits kernel.length)
      (compute csharp p kernel) := by
  refine ⟨complete_cost csharp p coefficientBits kernel bounded,?_⟩
  intro token returned
  cases token
  have accepted := (returned_iff csharp p kernel).mp returned
  exact ⟨accepted.1,accepted.2.1⟩

theorem returned_iff_emod (csharp : Bool) (p : Nat) (kernel : List Int) :
    (compute csharp p kernel).value=some () ↔
      3<p ∧ 2 ≤ kernel.length ∧ kernel.getD (kernel.length-1) 0%(p : Int)=1 := by
  rw [returned_iff]
  constructor
  · rintro ⟨field,length,monic⟩
    rw [normalize_exact csharp p (by omega)] at monic
    exact ⟨field,length,monic⟩
  · rintro ⟨field,length,monic⟩
    exact ⟨field,length,by rwa [normalize_exact csharp p (by omega)]⟩

theorem host_agreement (p : Nat) (kernel : List Int) : (compute false p kernel).value=(compute true p kernel).value := by
  cases first : (compute false p kernel).value with
  | none =>
    cases second : (compute true p kernel).value with
    | none => rfl
    | some token =>
      cases token
      have accepted := (returned_iff_emod true p kernel).mp second
      have returned := (returned_iff_emod false p kernel).mpr accepted
      rw [first] at returned
      contradiction
  | some token =>
    cases token
    exact ((returned_iff_emod true p kernel).mpr ((returned_iff_emod false p kernel).mp first)).symm

theorem last_index (kernel : List Int) (length : 2 ≤ kernel.length) :
    kernel.length-1<kernel.length ∧ 1 ≤ SEAVeluHeadWork.degree kernel := by
  unfold SEAVeluHeadWork.degree
  omega

end Cryptopals.SEAVeluHeaderWork
