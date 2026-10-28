import SEAEtaNewtonLoop
import SEAEtaNewtonSemantics
import SEAEtaExtractionRowWork

set_option autoImplicit false

/-! Actual modular arrays are canonical, not just congruent. Every emitted
manual quotient and every stored Newton row is canonical. Extraction keeps
the raw highest pivot canonical when its incoming row is canonical. -/
namespace Cryptopals.SEAEtaNewtonCanonical

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonLoop

def Canonical (p : Nat) (values : List Int) : Prop :=
  ∀ n,0 ≤ values.getD n 0 ∧ values.getD n 0 < (p : Int)

theorem zero_canonical (context : Context) (p : Nat) (mode : context.modulus=some p) :
    (0 : Int) ≤ 0 ∧ (0 : Int) < (p : Int) := by
  have valid := context.valid p mode
  exact ⟨le_refl _,by omega⟩

theorem division_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (values : List Int) (capacity divisor start : Nat) :
    Canonical p (SEAEtaNewtonDivision.run context capacity divisor values start).values := by
  intro n
  by_cases inside : n < (SEAEtaNewtonDivision.run context capacity divisor values start).values.length
  · have returned := SEAEtaNewtonSemantics.division_emitted_cell context values capacity divisor start n inside
    exact SEASeriesModularDivision.returned_canonical context (-(values.getD n 0)) divisor p _ mode
      (by simpa only [SEASeriesDivisionWork.compute,mode] using returned)
  · rw [List.getD_eq_default (n := n) (SEAEtaNewtonDivision.run context capacity divisor values start).values 0 (by omega)]
    exact zero_canonical context p mode

theorem stage_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (route : Route) (config : Config) (sums previous : Nat→List Int) (i : Nat) :
    Canonical p (SEAEtaNewtonStage.compute context route config sums previous i).values :=
  division_canonical context p mode _ _ i 0

theorem initial_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (route : Route) (config : Config) : Canonical p (initialRow route config) := by
  intro n
  cases n with
  | zero =>
      change (0 : Int) ≤ 1 ∧ (1 : Int) < (p : Int)
      have valid := context.valid p mode
      exact ⟨by decide,by omega⟩
  | succ n =>
      simp only [initialRow,List.getD_cons_succ]
      have zero : (List.replicate (target route config 0-1) (0 : Int)).getD n 0=0 := by simp
      rw [zero]
      exact zero_canonical context p mode

theorem store_canonical (p : Nat) (previous : Nat→List Int) (i : Nat) (row : List Int)
    (before : ∀ k < i,Canonical p (previous k)) (current : Canonical p row) :
    ∀ k < i+1,Canonical p (store previous i row k) := by
  intro k inside
  by_cases same : k=i
  · subst k; simpa only [stored_row] using current
  · rw [earlier_rows previous i k row (by omega)]
    exact before k (by omega)

theorem run_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (route : Route) (config : Config) (sums previous : Nat→List Int) (count i : Nat)
    (before : ∀ k < i,Canonical p (previous k)) :
    ∀ k < (run context route config sums count i previous).completed,
      Canonical p ((run context route config sums count i previous).history k) := by
  induction count generalizing i previous with
  | zero => exact before
  | succ count ih =>
      cases first : (SEAEtaNewtonStage.compute context route config sums previous i).failure with
      | some cell => simpa only [run,first] using before
      | none =>
          have stored := store_canonical p previous i _ before (stage_canonical context p mode route config sums previous i)
          have later := ih (i := i+1)
            (previous := store previous i (SEAEtaNewtonStage.compute context route config sums previous i).values) stored
          simpa only [run,first] using later

theorem complete_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (route : Route) (config : Config) (sums : Nat→List Int) :
    ∀ k < (compute context route config sums).completed,Canonical p ((compute context route config sums).history k) := by
  apply run_canonical context p mode route config sums (initialHistory route config) config.stages 1
  intro k inside
  have zero : k=0 := by omega
  subst k
  exact initial_canonical context p mode route config

theorem extraction_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat) (enough : weight < precision)
    (incoming : Canonical p input) :
    Canonical p (SEAEtaExtractionRowWork.compute context input basis precision weight).candidate := by
  intro degree
  by_cases inside : degree ≤ weight
  · change 0 ≤ (SEAEtaExtractionLoop.values (SEAEtaExtractionRowWork.core context input basis precision weight) weight).getD degree 0 ∧
      (SEAEtaExtractionLoop.values (SEAEtaExtractionRowWork.core context input basis precision weight) weight).getD degree 0 < (p : Int)
    rw [SEAEtaExtractionLoop.row_coefficient _ weight degree inside]
    change 0 ≤ (SEAEtaExtractionRowWork.core context input basis precision weight).coeff (weight-degree) ∧
      (SEAEtaExtractionRowWork.core context input basis precision weight).coeff (weight-degree) < (p : Int)
    by_cases top : weight-degree=0
    · rw [top,SEAEtaExtractionRowWork.core,SEAEtaExtractionBounds.first_coefficient_raw context _ basis precision weight (weight+1) (by omega)]
      exact incoming 0
    · exact SEAEtaExtractionBounds.later_coefficients_canonical context _ basis precision weight (weight+1) p
        enough (le_refl _) mode (weight-degree) (by omega) (by omega)
  · rw [List.getD_eq_default (n := degree) (SEAEtaExtractionRowWork.compute context input basis precision weight).candidate 0
      (by rw [SEAEtaExtractionRowWork.candidate_length]; omega)]
    exact zero_canonical context p mode

theorem canonical_value_eq (p : Nat) (left right : Int)
    (hl : 0 ≤ left ∧ left < (p : Int)) (hr : 0 ≤ right ∧ right < (p : Int))
    (same : (left : ZMod p)=(right : ZMod p)) : left=right := by
  have congruent := (ZMod.intCast_eq_intCast_iff' left right p).mp same
  rwa [Int.emod_eq_of_lt hl.1 hl.2,Int.emod_eq_of_lt hr.1 hr.2] at congruent

theorem canonical_rows_eq (p : Nat) (left right : List Int)
    (hl : Canonical p left) (hr : Canonical p right) (shape : left.length=right.length)
    (same : ∀ n < left.length,(left.getD n 0 : ZMod p)=(right.getD n 0 : ZMod p)) : left=right := by
  apply List.ext_getElem shape
  intro n a b
  have equal := canonical_value_eq p (left.getD n 0) (right.getD n 0) (hl n) (hr n) (same n a)
  simpa only [List.getD_eq_getElem _ _ a,List.getD_eq_getElem _ _ b] using equal

end Cryptopals.SEAEtaNewtonCanonical
