import SEAEtaSubstitution
import SEASeriesStreams

set_option autoImplicit false

/-! Python visits every retained coefficient; C# visits only multiples of
the substitution degree, including a final unused index advance. Both
source schedules derive the same array, and every snapshot array has the
original input height. Full-prefix input guarantees valid native reads. -/
namespace Cryptopals.SEAEtaSubstituteWork

open SEASeriesReductionWork EuclideanWorkBound

def visits (precision degree : Nat) : Nat := if precision=0 then 0 else (precision-1)/degree+1
def bits (precision degree : Nat) : Nat := (precision+degree+1).size
def unit (precision degree : Nat) : Nat := (2*bits precision degree+1)^2

def values (input : List Int) (degree precision : Nat) : List Int :=
  List.ofFn (fun n : Fin precision => if (n : Nat)%degree=0 then input.getD ((n : Nat)/degree) 0 else 0)

def snapshot (csharp : Bool) (input : List Int) (degree precision completed : Nat) : List Int :=
  List.ofFn (fun n : Fin precision =>
    if (n : Nat)%degree=0 ∧ (if csharp then (n : Nat)/degree< completed else (n : Nat)< completed) then
      input.getD ((n : Nat)/degree) 0 else 0)

theorem visit_bounds (precision degree : Nat) (positive : 0< precision) (hd : 0< degree) :
    (visits precision degree-1)*degree< precision ∧ precision≤ visits precision degree*degree ∧
      visits precision degree*degree< precision+degree := by
  have divided := Nat.mod_add_div (precision-1) degree
  rw [Nat.mul_comm degree ((precision-1)/degree)] at divided
  have remainder := Nat.mod_lt (precision-1) hd
  simp only [visits,Nat.ne_of_gt positive,ite_false,Nat.add_sub_cancel,Nat.add_mul,Nat.one_mul]
  omega

theorem visits_bound (precision degree : Nat) : visits precision degree≤ precision := by
  by_cases zero : precision=0
  · simp only [visits,zero,ite_true,le_refl]
  · have quotient := Nat.div_le_self (precision-1) degree
    simp only [visits,zero,ite_false]
    omega

theorem index_visited (precision degree index : Nat) (positive : 0< precision) (hd : 0< degree) :
    index< visits precision degree ↔ index*degree< precision := by
  have bounds := visit_bounds precision degree positive hd
  constructor
  · intro inside
    have lower : index≤ visits precision degree-1 := by omega
    exact (Nat.mul_le_mul_right degree lower).trans_lt bounds.1
  · intro inside
    by_contra outside
    have greater := Nat.mul_le_mul_right degree (show visits precision degree≤ index by omega)
    omega

theorem quotient_visited (precision degree n : Nat) (positive : 0< precision) (inside : n< precision) :
    n/degree< visits precision degree := by
  have within := Nat.div_le_div_right (c := degree) (show n≤ precision-1 by omega)
  simp only [visits,Nat.ne_of_gt positive,ite_false]
  omega

theorem read_inside (input : List Int) (degree precision n : Nat) (inside : n< precision)
    (allocated : precision≤ input.length) : n/degree< input.length :=
  (Nat.div_le_self n degree).trans_lt (inside.trans_le allocated)

theorem output_length (input : List Int) (degree precision : Nat) : (values input degree precision).length=precision := List.length_ofFn

theorem coefficient (input : List Int) (degree precision n : Nat) (inside : n< precision) :
    (values input degree precision).getD n 0=if n%degree=0 then input.getD (n/degree) 0 else 0 := by
  rw [List.getD_eq_getElem _ _ (by rw [output_length]; exact inside)]
  exact List.getElem_ofFn _

theorem output_bounds (input : List Int) (degree precision inputBits : Nat) (bounded : Bounded input inputBits) :
    Bounded (values input degree precision) inputBits := by
  intro value member
  obtain ⟨index,rfl⟩ := List.mem_ofFn.mp member
  split
  · exact getD_bits input inputBits _ bounded
  · simp

theorem partial_bounds (csharp : Bool) (input : List Int) (degree precision completed inputBits : Nat)
    (bounded : Bounded input inputBits) : Bounded (snapshot csharp input degree precision completed) inputBits := by
  intro value member
  obtain ⟨index,rfl⟩ := List.mem_ofFn.mp member
  by_cases used : (index : Nat)%degree=0 ∧
      (if csharp then (index : Nat)/degree<completed else (index : Nat)<completed)
  · simpa only [used,and_self,ite_true] using getD_bits input inputBits ((index : Nat)/degree) bounded
  · simp only [used,ite_false,Int.natAbs_zero,Nat.size_zero,Nat.zero_le]

theorem partial_finished (csharp : Bool) (input : List Int) (degree precision : Nat) (positive : 0< precision) :
    snapshot csharp input degree precision (if csharp then visits precision degree else precision)=values input degree precision := by
  apply List.ext_getElem
  · simp only [snapshot,values,List.length_ofFn]
  · intro n left right
    have inside : n< precision := by simpa only [snapshot,List.length_ofFn] using left
    have divided := quotient_visited precision degree n positive inside
    cases csharp <;> simp only [snapshot,values,List.getElem_ofFn,Bool.false_eq_true,ite_false,ite_true,inside,divided,and_true]

theorem constant_preserved (input : List Int) (degree precision : Nat) (positive : 0< precision) :
    (values input degree precision).getD 0 0=input.getD 0 0 := by
  rw [coefficient input degree precision 0 positive]
  simp only [Nat.zero_mod,Nat.zero_div,ite_true]

def pythonCell (input : List Int) (degree n : Nat) : Nat :=
  divisionCharge n degree+divisionCharge (n%degree) 0+divisionCharge n 1+3+
    if n%degree=0 then divisionCharge n degree+(input.getD (n/degree) 0).natAbs.size+n.size+4 else 0

def csharpCell (input : List Int) (degree precision n : Nat) : Nat :=
  divisionCharge n precision+2*divisionCharge n degree+(input.getD (n/degree) 0).natAbs.size+n.size+7

def pythonWork (input : List Int) (degree precision : Nat) : Nat :=
  precision+5+(∑ n∈Finset.range precision,pythonCell input degree n)+1

def csharpWork (input : List Int) (degree precision : Nat) : Nat :=
  precision+5+(∑ index∈Finset.range (visits precision degree),csharpCell input degree precision (index*degree))+
    divisionCharge (visits precision degree*degree) precision+1

def visitBudget (degree precision inputBits : Nat) : Nat := 5*unit precision degree+inputBits+bits precision degree+12
def budget (degree precision inputBits : Nat) : Nat := precision+5+(precision+1)*visitBudget degree precision inputBits

theorem charge_le (degree precision left right : Nat) (hl : left≤ precision+degree+1) (hr : right≤ precision+degree+1) :
    divisionCharge left right≤ unit precision degree := by
  have cap : precision+degree+1<2^(precision+degree+1).size := Nat.size_le.mp (le_refl _)
  exact division_charge_bound left right (bits precision degree) (hl.trans_lt cap) (hr.trans_lt cap)

theorem python_cell_cost (input : List Int) (degree precision inputBits n : Nat)
    (hd : 0< degree) (inside : n< precision) (bounded : Bounded input inputBits) :
    pythonCell input degree n≤ visitBudget degree precision inputBits := by
  have first := charge_le degree precision n degree (by omega) (by omega)
  have second := charge_le degree precision (n%degree) 0 (by have := Nat.mod_lt n hd; omega) (by omega)
  have increment := charge_le degree precision n 1 (by omega) (by omega)
  have read := getD_bits input inputBits (n/degree) bounded
  have index : n.size≤ bits precision degree := Nat.size_le_size (by omega)
  unfold pythonCell visitBudget
  split <;> omega

theorem csharp_cell_cost (input : List Int) (degree precision inputBits n : Nat)
    (inside : n< precision) (bounded : Bounded input inputBits) :
    csharpCell input degree precision n≤ visitBudget degree precision inputBits := by
  have guard := charge_le degree precision n precision (by omega) (by omega)
  have arithmetic := charge_le degree precision n degree (by omega) (by omega)
  have read := getD_bits input inputBits (n/degree) bounded
  have index : n.size≤ bits precision degree := Nat.size_le_size (by omega)
  unfold csharpCell visitBudget
  omega

theorem python_complete_cost (input : List Int) (degree precision inputBits : Nat)
    (hd : 0< degree) (bounded : Bounded input inputBits) : pythonWork input degree precision≤ budget degree precision inputBits := by
  have summed := Finset.sum_le_sum (fun n (member : n∈Finset.range precision) =>
    python_cell_cost input degree precision inputBits n hd (Finset.mem_range.mp member) bounded)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul] at summed
  unfold pythonWork budget visitBudget at *
  nlinarith

theorem csharp_complete_cost (input : List Int) (degree precision inputBits : Nat)
    (positive : 0< precision) (hd : 0< degree) (bounded : Bounded input inputBits) :
    csharpWork input degree precision≤ budget degree precision inputBits := by
  have summed := Finset.sum_le_sum (fun index (member : index∈Finset.range (visits precision degree)) =>
    csharp_cell_cost input degree precision inputBits (index*degree)
      ((index_visited precision degree index positive hd).mp (Finset.mem_range.mp member)) bounded)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul] at summed
  have lastIndex := (visit_bounds precision degree positive hd).2.2
  have last := charge_le degree precision (visits precision degree*degree) precision (by omega) (by omega)
  have count := Nat.mul_le_mul_right (visitBudget degree precision inputBits) (visits_bound precision degree)
  unfold csharpWork budget visitBudget at *
  nlinarith

theorem generator_final_advance (precision degree : Nat) (positive : 0< precision) (hd : 0< degree)
    (divides : degree∣precision) : visits precision degree*degree=precision := by
  have bounds := visit_bounds precision degree positive hd
  have difference : degree∣visits precision degree*degree-precision := by
    exact Nat.dvd_sub (dvd_mul_left degree (visits precision degree)) divides
  have below : visits precision degree*degree-precision< degree := by omega
  have zero := Nat.eq_zero_of_dvd_of_lt difference below
  omega

theorem source_eta_coefficient {R : Type*} [CommRing R] (input : List Int) (degree precision n : Nat)
    (positive : 0< precision) (hd : 0< degree) (inside : n< precision)
    (source : ∀ k< precision,input.getD k 0=SEAEtaSourceLoop.whileCell precision k) :
    ((values input degree precision).getD n 0 : R)=PowerSeries.coeff n
      (PowerSeries.subst (PowerSeries.X^degree) (PowerSeries.pentagonalSeries R)) := by
  rw [coefficient input degree precision n inside]
  have read := source (n/degree) ((Nat.div_le_self _ _).trans_lt inside)
  have target := SEAEtaSubstitution.source_substitute_correct (R := R) precision degree n positive hd inside
  by_cases matchable : n%degree=0
  · simp only [matchable,ite_true,read]
    simpa only [SEAEtaSubstitution.sourceSubstitute,matchable,ite_true] using target
  · simp only [matchable,ite_false,Int.cast_zero]
    simpa only [SEAEtaSubstitution.sourceSubstitute,matchable,ite_false] using target

end Cryptopals.SEAEtaSubstituteWork
