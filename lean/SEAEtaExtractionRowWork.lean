import SEAEtaExtractionBounds
import SEAEtaResidualScan

set_option autoImplicit false

/-! One complete source row: copy, allocate, descend, scan and reject.
Residual rejection is an output of the program, never an input premise
for its complete cost.  Low-first row arrays are views of the actual
degree writes, not an extra uncharged reversal algorithm. -/
namespace Cryptopals.SEAEtaExtractionRowWork

open SEASeriesReductionWork SEAEtaExtractionLoop SEAEtaExtractionBounds

def core (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) : SEAEtaExtractionLoop.Report :=
  run context (fun n => input.getD n 0) basis precision weight (weight+1)

def setupCost (input : List Int) (weight : Nat) : Nat :=
  2*input.length+(weight+1)+(∑ n∈Finset.range input.length,(input.getD n 0).natAbs.size)+
    SchoofCrtStepWork.charge weight 1+8

def setupBudget (precision weight inputBits : Nat) : Nat :=
  2*precision+(weight+1)+precision*inputBits+SchoofCrtStepWork.charge weight 1+8

structure Report where
  candidate : List Int
  residual : List Int
  failure : Option Nat
  checked : Nat
  updates : Nat
  work : Nat

def compute (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) : Report :=
  let made := core context input basis precision weight
  let residual := residualValues made precision
  let scanned := SEAEtaResidualScan.run residual 0
  ⟨values made weight,residual,scanned.first,scanned.checked,made.updates,
    setupCost input weight+made.work+SEAEtaExtractionLoop.finalControls+scanned.work+1⟩

def budget (context : Context) (precision weight inputBits basisBits : Nat) : Nat :=
  setupBudget precision weight inputBits+
    SEAEtaExtractionBounds.budget context precision weight inputBits basisBits (weight+1)+
    SEAEtaExtractionLoop.finalControls+
    SEAEtaResidualScan.budget precision (bits context inputBits basisBits (weight+1))+1

theorem input_bounds (input : List Int) (basis : Nat→Nat→Int) (precision weight inputBits basisBits : Nat)
    (hi : Bounded input inputBits)
    (hb : ∀ degree ≤ weight,∀ n<precision,(basis degree n).natAbs.size ≤ basisBits) :
    InputsBounded (fun n => input.getD n 0) basis precision weight inputBits basisBits :=
  ⟨fun n _ => getD_bits input inputBits n hi,hb⟩

theorem setup_cost (input : List Int) (precision weight inputBits : Nat)
    (length : input.length=precision) (bounded : Bounded input inputBits) :
    setupCost input weight ≤ setupBudget precision weight inputBits := by
  have copied := Finset.sum_le_sum (s := Finset.range input.length) (fun n _ => getD_bits input inputBits n bounded)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id,length] at copied
  dsimp only [setupCost,setupBudget]
  rw [length]
  omega

theorem candidate_length (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (compute context input basis precision weight).candidate.length=weight+1 := row_length _ _

theorem residual_length (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (compute context input basis precision weight).residual.length=precision := SEAEtaExtractionLoop.residual_length _ _

theorem candidate_bounds (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits : Nat) (enough : weight<precision) (hi : Bounded input inputBits)
    (hb : ∀ degree ≤ weight,∀ n<precision,(basis degree n).natAbs.size ≤ basisBits) :
    Bounded (compute context input basis precision weight).candidate (bits context inputBits basisBits (weight+1)) :=
  row_bounds context _ basis precision weight inputBits basisBits (weight+1) enough (le_refl _)
    (input_bounds input basis precision weight inputBits basisBits hi hb)

theorem residual_bounds (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits : Nat) (enough : weight<precision) (hi : Bounded input inputBits)
    (hb : ∀ degree ≤ weight,∀ n<precision,(basis degree n).natAbs.size ≤ basisBits) :
    Bounded (compute context input basis precision weight).residual (bits context inputBits basisBits (weight+1)) :=
  residual_list_bounds context _ basis precision weight inputBits basisBits (weight+1) enough (le_refl _)
    (input_bounds input basis precision weight inputBits basisBits hi hb)

theorem complete_cost (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight inputBits basisBits : Nat) (length : input.length=precision) (enough : weight<precision)
    (hi : Bounded input inputBits)
    (hb : ∀ degree ≤ weight,∀ n<precision,(basis degree n).natAbs.size ≤ basisBits) :
    (compute context input basis precision weight).work ≤ budget context precision weight inputBits basisBits := by
  have copied := setup_cost input precision weight inputBits length hi
  have made := SEAEtaExtractionBounds.complete_cost context _ basis precision weight inputBits basisBits
    (weight+1) enough (le_refl _) (input_bounds input basis precision weight inputBits basisBits hi hb)
  have bounded := residual_list_bounds context (fun n => input.getD n 0) basis precision weight inputBits basisBits
    (weight+1) enough (le_refl _) (input_bounds input basis precision weight inputBits basisBits hi hb)
  have scanned := SEAEtaResidualScan.complete_cost _ 0 _ bounded
  rw [SEAEtaExtractionLoop.residual_length] at scanned
  dsimp only [compute,core,budget] at *
  omega

theorem accepted_iff (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (compute context input basis precision weight).failure=none ↔
      ∀ n<precision,(core context input basis precision weight).residual n=0 := by
  change (SEAEtaResidualScan.run (residualValues (core context input basis precision weight) precision) 0).first=none ↔ _
  rw [SEAEtaResidualScan.accepted_iff]
  constructor
  · intro all n inside
    exact all _ (List.mem_ofFn.mpr ⟨⟨n,inside⟩,rfl⟩)
  · intro all value member
    obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
    exact all n n.isLt

theorem checked_le_precision (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (compute context input basis precision weight).checked ≤ precision := by
  change (SEAEtaResidualScan.run (residualValues (core context input basis precision weight) precision) 0).checked ≤ precision
  have checked := SEAEtaResidualScan.checked_le_length (residualValues (core context input basis precision weight) precision) 0
  simpa only [SEAEtaExtractionLoop.residual_length] using checked

theorem accepted_checked (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat)
    (accepted : (compute context input basis precision weight).failure=none) :
    (compute context input basis precision weight).checked=precision := by
  change (SEAEtaResidualScan.run (residualValues (core context input basis precision weight) precision) 0).checked=precision
  have all := (SEAEtaResidualScan.accepted_iff _ 0).mp accepted
  have checked := SEAEtaResidualScan.all_zero_checked _ 0 all
  simpa only [SEAEtaExtractionLoop.residual_length] using checked

theorem rejected_inside (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight index : Nat)
    (rejected : (compute context input basis precision weight).failure=some index) : index<precision := by
  have inside := (SEAEtaResidualScan.rejected_inside _ 0 index rejected).2
  simpa only [Nat.zero_add,SEAEtaExtractionLoop.residual_length] using inside

theorem rejected_checked (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight index : Nat)
    (rejected : (compute context input basis precision weight).failure=some index) :
    (compute context input basis precision weight).checked=index+1 := by
  change (SEAEtaResidualScan.run (residualValues (core context input basis precision weight) precision) 0).checked=index+1
  simpa only [Nat.sub_zero] using SEAEtaResidualScan.rejected_checked _ 0 index rejected

theorem rejected_value (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight index : Nat)
    (rejected : (compute context input basis precision weight).failure=some index) :
    (core context input basis precision weight).residual index≠0 := by
  have bad := SEAEtaResidualScan.rejected_value _ 0 index rejected
  simp only [Nat.sub_zero] at bad
  rwa [SEAEtaExtractionLoop.residual_coefficient _ precision index (rejected_inside context input basis precision weight index rejected)] at bad

theorem rejected_previous_zero (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight index n : Nat)
    (rejected : (compute context input basis precision weight).failure=some index) (earlier : n < index) :
    (core context input basis precision weight).residual n=0 := by
  have before := SEAEtaResidualScan.rejected_previous_zero _ 0 index n rejected (by simpa only [Nat.sub_zero] using earlier)
  have inside := rejected_inside context input basis precision weight index rejected
  rwa [SEAEtaExtractionLoop.residual_coefficient _ precision n (by omega)] at before

theorem pole_cells_cleared (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat)
    (enough : weight<precision) (heads : ∀ degree ≤ weight,basis degree 0=1) :
    ∀ n ≤ weight,(core context input basis precision weight).residual n=0 := by
  intro n within
  exact SEAEtaExtractionLoop.pole_cells_cleared context _ basis precision weight (weight+1) enough (le_refl _) heads n (by omega)

theorem rejection_after_pole (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight index : Nat)
    (enough : weight<precision) (heads : ∀ degree ≤ weight,basis degree 0=1)
    (rejected : (compute context input basis precision weight).failure=some index) : weight < index := by
  by_contra invalid
  exact rejected_value context input basis precision weight index rejected
    (pole_cells_cleared context input basis precision weight enough heads index (by omega))

theorem highest_coefficient_raw (context : Context) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (compute context input basis precision weight).candidate.getD weight 0=input.getD 0 0 := by
  change (values (core context input basis precision weight) weight).getD weight 0=input.getD 0 0
  rw [SEAEtaExtractionLoop.row_coefficient _ weight weight (le_refl _)]
  change (core context input basis precision weight).coeff (weight-weight)=_
  rw [Nat.sub_self]
  exact first_coefficient_raw context _ basis precision weight (weight+1) (by omega)

theorem later_coefficients_canonical (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight degree p : Nat) (enough : weight<precision) (later : degree<weight)
    (mode : context.modulus=some p) :
    0 ≤ (compute context input basis precision weight).candidate.getD degree 0 ∧
      (compute context input basis precision weight).candidate.getD degree 0<(p : Int) := by
  change 0 ≤ (values (core context input basis precision weight) weight).getD degree 0 ∧
    (values (core context input basis precision weight) weight).getD degree 0 < (p : Int)
  simp only [SEAEtaExtractionLoop.row_coefficient _ weight degree (by omega)]
  exact SEAEtaExtractionBounds.later_coefficients_canonical context _ basis precision weight (weight+1) p
    enough (le_refl _) mode (weight-degree) (by omega) (by omega)

end Cryptopals.SEAEtaExtractionRowWork
