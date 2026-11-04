import SEAMembershipHeaderWork
import SEAMembershipPolynomialWork
import SchoofFreshDivisionWork

set_option autoImplicit false
set_option Elab.async false

/-! A fresh membership invocation. `none` encodes the empty kernel;
`some low` encodes the original raw monic array `low++[1]`. This is the
domain supplied by the checked eigenvalue wrapper, without an added
source guard. A missing Boolean represents argument rejection. Every
nonempty call creates its own division-polynomial factory/cache. -/
namespace Cryptopals.SEAFreshMembershipWork

open Polynomial SchoofIntBridge SchoofTorsionRing SEAKernelGcdRawFinish

structure Report where
  result : Option Bool
  cost : Nat

def kernelArray : Option (List Int) → List Int
  | none => []
  | some low => kernel low

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (input : Option (List Int)) : Report :=
  let header := SEAMembershipHeaderWork.compute csharp p ell
  if header.accepted=true then
    match input with
    | none => ⟨some false,header.work+3⟩
    | some low =>
        let prepared := SchoofFreshDivisionWork.compute csharp p a b ell
        match prepared.result with
        | none => ⟨none,header.work+SchoofWeightedMemoBounds.total prepared+3⟩
        | some polynomial =>
            let checked := SEAMembershipPolynomialWork.verify (!csharp) p low polynomial
            ⟨some checked.accepted,header.work+SchoofWeightedMemoBounds.total prepared+checked.cost+6⟩
  else ⟨none,header.work+1⟩

def width (length ell : Nat) : Nat := max length (ell^2+1)

def budget (csharp : Bool) (p parameterBits coefficientBits length ell : Nat) : Nat :=
  SEAKernelHeaderWork.budget p ell+SchoofFreshDivisionWork.budget csharp p.size parameterBits ell+
    SEAMembershipPolynomialWork.budget p coefficientBits (width length ell)+6

theorem rejected_header_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (input : Option (List Int)) (rejected : (SEAMembershipHeaderWork.compute csharp p ell).accepted≠true) :
    compute csharp p a b ell input=⟨none,(SEAMembershipHeaderWork.compute csharp p ell).work+1⟩ := by
  simp only [compute,ite_eq_right rejected]

theorem empty_kernel_prefix (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true) :
    compute csharp p a b ell none=⟨some false,(SEAMembershipHeaderWork.compute csharp p ell).work+3⟩ := by
  simp only [compute,ite_eq_left accepted]

theorem monic_execution (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true) :
    let field := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted).1
    let polynomial := SchoofFreshDivisionWork.coefficients p field a b ell
    let checked := SEAMembershipPolynomialWork.verify (!csharp) p low polynomial
    compute csharp p a b ell (some low)=
      ⟨some checked.accepted,(SEAMembershipHeaderWork.compute csharp p ell).work+
        SchoofWeightedMemoBounds.total (SchoofFreshDivisionWork.compute csharp p a b ell)+checked.cost+6⟩ := by
  have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted
  have odd := SEAMembershipHeaderWork.accepted_odd csharp p ell accepted
  have generated := SchoofFreshDivisionWork.computed_coefficients csharp p ready.1 a b ell odd.1 odd.2
  simp only [compute,ite_eq_left accepted,generated]

theorem complete_monic_cost (csharp : Bool) (p parameterBits coefficientBits : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) (low : List Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (rawBound : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    (compute csharp p a b ell (some low)).cost ≤ budget csharp p parameterBits coefficientBits (kernel low).length ell := by
  have headerCost := SEAMembershipHeaderWork.complete_cost csharp p ell
  by_cases accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true
  · have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted
    let polynomial := SchoofFreshDivisionWork.coefficients p ready.1 a b ell
    have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
    have generatedCost := SchoofFreshDivisionWork.complete_cost csharp p p.size parameterBits ready.1 within a b ell ha hb
    have polynomialBound := SchoofFreshDivisionWork.coefficient_bounded p p.size ready.1 within a b ell
    have canonical := SchoofFreshDivisionWork.coefficient_canonical p ready.1 a b ell
    have checkCost := SEAMembershipPolynomialWork.complete_cost (!csharp) p coefficientBits (width (kernel low).length ell)
      low polynomial (by unfold width; omega) (by unfold width; exact polynomialBound.1.trans (Nat.le_max_right _ _)) rawBound canonical
    rw [monic_execution csharp p a b ell low accepted]
    dsimp only
    change (SEAMembershipHeaderWork.compute csharp p ell).work+
      SchoofWeightedMemoBounds.total (SchoofFreshDivisionWork.compute csharp p a b ell)+
      (SEAMembershipPolynomialWork.verify (!csharp) p low polynomial).cost+6 ≤ _
    unfold budget
    omega
  · rw [rejected_header_prefix csharp p a b ell (some low) accepted]
    dsimp only
    unfold budget
    omega

theorem complete_empty_cost (csharp : Bool) (p parameterBits coefficientBits : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat) :
    (compute csharp p a b ell none).cost ≤ budget csharp p parameterBits coefficientBits 0 ell := by
  have headerCost := SEAMembershipHeaderWork.complete_cost csharp p ell
  by_cases accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true
  · rw [empty_kernel_prefix csharp p a b ell accepted]
    dsimp only
    unfold budget
    omega
  · rw [rejected_header_prefix csharp p a b ell none accepted]
    dsimp only
    unfold budget
    omega

theorem accepted_iff_division_factor (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int) :
    (compute csharp p a b ell (some low)).result=some true ↔
      (SEAMembershipHeaderWork.compute csharp p ell).accepted=true ∧
        fromCoefficients (castCoefficients p (kernel low)) ∣
          (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) := by
  by_cases accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true
  · have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted
    have odd := SEAMembershipHeaderWork.accepted_odd csharp p ell accepted
    rw [monic_execution csharp p a b ell low accepted]
    dsimp only
    simp only [Option.some.injEq,true_and,accepted]
    rw [SEAMembershipPolynomialWork.accepted_iff_factor]
    rw [← SchoofFreshDivisionWork.coefficient_meaning p ready.1 a b ell odd.1 odd.2]
    rfl
  · rw [rejected_header_prefix csharp p a b ell (some low) accepted]
    simp [accepted]

theorem exact_generated_degree (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (accepted : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true) :
    let field := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted).1
    (fromCoefficients (castCoefficients p (SchoofFreshDivisionWork.coefficients p field a b ell))).natDegree=(ell^2-1)/2 ∧
      (SchoofFreshDivisionWork.coefficients p field a b ell).length=(ell^2-1)/2+1 := by
  have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp accepted
  have odd := SEAMembershipHeaderWork.accepted_odd csharp p ell accepted
  have nonzero := SEAMembershipHeaderWork.accepted_prime_to_field csharp p ell accepted
  exact ⟨SchoofFreshDivisionWork.coefficient_degree p ready.1 a b ell odd.1 odd.2 nonzero,
    SchoofFreshDivisionWork.coefficient_length p ready.1 a b ell (by omega) odd.2 nonzero⟩

end Cryptopals.SEAFreshMembershipWork
