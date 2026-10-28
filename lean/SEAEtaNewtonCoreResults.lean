import SEAEtaNewtonCoreWork
import SEAEtaNewtonPolynomialSource
import SEAEtaNewtonCanonical

set_option autoImplicit false

/-! Returned rows of both complete cores are the actual integral eta norm
coefficients, in their low-first allocated windows. Every acceptance and
residual conclusion is derived. Canonicality gives exact array agreement
across both recovery orders and the two host contexts. -/
namespace Cryptopals.SEAEtaNewtonCoreResults

open SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonLayout
open SEAEtaNewtonSourceInputs SEAEtaNewtonSourceExtraction SEAEtaNewtonPolynomialInputs
open SEAEtaNewtonCoreWork

variable {R : Type*} [CommRing R]

def Admissible (context : Context) (ell : Nat) : Prop :=
  ∀ p,context.modulus=some p → ∀ j,0 < j → j ≤ ell+1 → j.Coprime p

def normRows (context : Context) (ell verification : Nat) : List (List Int) :=
  List.ofFn (fun i : Fin (ell+2) => (normRow context ell verification i).candidate)

def outputs (context : Context) (route : Route) (ell verification : Nat) : List (List Int) :=
  match route with
  | .series => normRows context ell verification
  | .polynomial => SEAEtaNewtonLoop.matrix (polynomialNewton context ell verification)

def RowsSpec (f : Int→+*R) (ell verification : Nat) [NeZero ell] (rows : List (List Int)) : Prop :=
  rows.length=ell+2 ∧ ∀ i ≤ ell+1,(rows.getD i []).length=pole ell i+1 ∧
    ∀ n,f ((rows.getD i []).getD n 0)=f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)

theorem rows_getD (rows : Nat→List Int) (count i : Nat) (inside : i < count) :
    (List.ofFn (fun k : Fin count => rows k)).getD i []=rows i := by
  rw [List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; exact inside)]
  exact List.getElem_ofFn _

theorem none_admissible (context : Context) (ell : Nat) (mode : context.modulus=none) : Admissible context ell := by
  intro p impossible
  rw [mode] at impossible
  cases impossible

theorem series_newton_accepts (context : Context) (ell verification : Nat) [NeZero ell]
    (admissible : Admissible context ell) : (newton context ell verification).failure=none := by
  cases mode : context.modulus with
  | none => exact (SEAEtaNewtonNormSource.integer_complete context ell verification mode).1
  | some p => exact (SEAEtaNewtonNormSource.modular_complete context ell verification p mode (admissible p mode)).1

theorem polynomial_newton_accepts (context : Context) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (polynomialNewton context ell verification).failure=none := by
  cases mode : context.modulus with
  | none => exact (SEAEtaNewtonPolynomialSource.integer_complete context ell verification mode).1
  | some p => exact (SEAEtaNewtonPolynomialSource.modular_complete context ell verification p mode (admissible p mode)).1

theorem series_collection (context : Context) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (seriesExtraction context ell verification).failure=none ∧
      (seriesExtraction context ell verification).rows=some (normRows context ell verification) := by
  have all : ∀ input∈seriesInputs context ell verification,
      (SEAEtaExtractionRows.rowReport context (basis context ell verification) (precision ell verification) input).failure=none := by
    intro input member
    obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
    have stage : (i : Nat) ≤ ell+1 := by omega
    cases mode : context.modulus with
    | none => exact integer_norm_accepted context ell verification i mode stage
    | some p => exact modular_norm_accepted context ell verification i p mode (admissible p mode) stage
  have accepted := (SEAEtaExtractionRows.accepted_iff context (basis context ell verification)
    (precision ell verification) (seriesInputs context ell verification).length (seriesInputs context ell verification) 0).mpr all
  have rows := (SEAEtaExtractionRows.accepted_rows context (basis context ell verification)
    (precision ell verification) (seriesInputs context ell verification).length (seriesInputs context ell verification) 0 all).1
  refine ⟨accepted,?_⟩
  change (seriesExtraction context ell verification).rows=_ at rows
  rw [rows,seriesInputs,List.map_ofFn]
  rfl

theorem core_returns (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (compute context route ell verification).rows=some (outputs context route ell verification) ∧
      (compute context route ell verification).failure=none := by
  cases route with
  | series =>
      have collection := series_collection context ell verification admissible
      rw [series_core_view,series_newton_accepts context ell verification admissible]
      refine ⟨collection.2,?_⟩
      rw [collection.1]
      rfl
  | polynomial =>
      rw [polynomial_core_view,actual_extraction_accepted context ell verification,
        polynomial_newton_accepts context ell verification admissible]
      exact ⟨rfl,rfl⟩

theorem candidate_cell (context : Context) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight degree : Nat) (inside : degree ≤ weight) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).candidate.getD degree 0=
      (SEAEtaExtractionRowWork.core context input basis precision weight).coeff (weight-degree) :=
  SEAEtaExtractionLoop.row_coefficient _ weight degree inside

theorem integer_norm_row_cells (context : Context) (ell verification i n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) (stage : i ≤ ell+1) :
    (normRow context ell verification i).candidate.getD n 0=
      (SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n := by
  by_cases inside : n ≤ pole ell i
  · rw [normRow,candidate_cell _ _ _ _ _ n inside,
      congrFun (integer_norm_solution context ell verification i mode stage).1 (pole ell i-n),
      SEAEtaNewtonPolynomialSource.row_polynomial_cell,ite_eq_left inside]
  · have shape : (normRow context ell verification i).candidate.length=pole ell i+1 :=
      SEAEtaExtractionRowWork.candidate_length context _ _ _ _
    rw [List.getD_eq_default (n := n) (normRow context ell verification i).candidate 0 (by omega),
      SEAEtaNewtonPolynomialSource.row_polynomial_cell,ite_eq_right inside]

theorem modular_norm_row_cells (context : Context) (ell verification i n p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (stage : i ≤ ell+1) :
    ((normRow context ell verification i).candidate.getD n 0 : ZMod p)=
      ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n : ZMod p) := by
  by_cases inside : n ≤ pole ell i
  · rw [normRow,candidate_cell _ _ _ _ _ n inside,
      SEAEtaNewtonPolynomialSource.row_polynomial_cell,ite_eq_left inside]
    exact congrFun (modular_norm_solution context ell verification i p mode units stage).1 (pole ell i-n)
  · have shape : (normRow context ell verification i).candidate.length=pole ell i+1 :=
      SEAEtaExtractionRowWork.candidate_length context _ _ _ _
    rw [List.getD_eq_default (n := n) (normRow context ell verification i).candidate 0 (by omega),
      Int.cast_zero,SEAEtaNewtonPolynomialSource.row_polynomial_cell,ite_eq_right inside,Int.cast_zero]

theorem norm_rows_spec (f : Int→+*R) (context : Context) (ell verification : Nat) [NeZero ell]
    (cells : ∀ i ≤ ell+1,∀ n,f ((normRow context ell verification i).candidate.getD n 0)=
      f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)) :
    RowsSpec f ell verification (normRows context ell verification) := by
  refine ⟨List.length_ofFn,?_⟩
  intro i stage
  rw [normRows,rows_getD (fun j => (normRow context ell verification j).candidate) (ell+2) i (by omega)]
  exact ⟨SEAEtaExtractionRowWork.candidate_length context _ _ _ _,cells i stage⟩

theorem polynomial_rows_spec (f : Int→+*R) (context : Context) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (accepted : (polynomialNewton context ell verification).failure=none)
    (cells : ∀ i ≤ ell+1,∀ n,f (((polynomialNewton context ell verification).history i).getD n 0)=
      f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification i).coeff n)) :
    RowsSpec f ell verification (SEAEtaNewtonLoop.matrix (polynomialNewton context ell verification)) := by
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .polynomial _ _ accepted).1
  have completed : (polynomialNewton context ell verification).completed=ell+2 := by
    change (polynomialNewton context ell verification).completed=(ell+1)+1 at count
    omega
  have shaped := (SEAEtaNewtonHistoryBounds.complete_history context .polynomial (polynomialConfig context ell verification)
    (polynomialSums context ell verification) (selected_polynomial_domain context ell verification (NeZero.pos ell))
    (polynomial_sources_bounded context ell verification (NeZero.pos ell) (actual_extraction_accepted context ell verification))).2
  refine ⟨(SEAEtaNewtonLoop.matrix_length _).trans completed,?_⟩
  intro i stage
  have before : i < (polynomialNewton context ell verification).completed := by omega
  rw [SEAEtaNewtonLoop.matrix_coefficient _ i before]
  exact ⟨shaped i before,cells i stage⟩

theorem integer_outputs (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) :
    RowsSpec (RingHom.id Int) ell verification (outputs context route ell verification) := by
  cases route with
  | series =>
      exact norm_rows_spec (RingHom.id Int) context ell verification
        (fun i stage n => integer_norm_row_cells context ell verification i n mode stage)
  | polynomial =>
      exact polynomial_rows_spec (RingHom.id Int) context ell verification
        (polynomial_newton_accepts context ell verification (none_admissible context ell mode))
        (fun i stage n => SEAEtaNewtonPolynomialSource.integer_cells context ell verification i n mode stage)

theorem modular_outputs (context : Context) (route : Route) (ell verification p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) :
    RowsSpec (Int.castRingHom (ZMod p)) ell verification (outputs context route ell verification) := by
  cases route with
  | series =>
      exact norm_rows_spec (Int.castRingHom (ZMod p)) context ell verification
        (fun i stage n => modular_norm_row_cells context ell verification i n p mode units stage)
  | polynomial =>
      have accepted := (SEAEtaNewtonPolynomialSource.modular_complete context ell verification p mode units).1
      exact polynomial_rows_spec (Int.castRingHom (ZMod p)) context ell verification accepted
        (fun i stage n => SEAEtaNewtonPolynomialSource.modular_cells context ell verification p i n mode units stage)

theorem modular_outputs_canonical (context : Context) (route : Route) (ell verification p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) :
    ∀ i ≤ ell+1,SEAEtaNewtonCanonical.Canonical p ((outputs context route ell verification).getD i []) := by
  intro i stage
  cases route with
  | series =>
      change SEAEtaNewtonCanonical.Canonical p ((normRows context ell verification).getD i [])
      rw [normRows,rows_getD (fun j => (normRow context ell verification j).candidate) (ell+2) i (by omega)]
      apply SEAEtaNewtonCanonical.extraction_canonical context p mode _ _ _ _
        (SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage)
      have accepted := (SEAEtaNewtonNormSource.modular_complete context ell verification p mode units).1
      have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .series _ _ accepted).1
      have before : i < (newton context ell verification).completed := by
        change (newton context ell verification).completed=(ell+1)+1 at count
        omega
      exact SEAEtaNewtonCanonical.complete_canonical context p mode .series _ _ i before
  | polynomial =>
      have accepted := (SEAEtaNewtonPolynomialSource.modular_complete context ell verification p mode units).1
      have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .polynomial _ _ accepted).1
      have before : i < (polynomialNewton context ell verification).completed := by
        change (polynomialNewton context ell verification).completed=(ell+1)+1 at count
        omega
      change SEAEtaNewtonCanonical.Canonical p ((SEAEtaNewtonLoop.matrix (polynomialNewton context ell verification)).getD i [])
      rw [SEAEtaNewtonLoop.matrix_coefficient _ i before]
      exact SEAEtaNewtonCanonical.complete_canonical context p mode .polynomial _ _ i before

theorem integer_rows_unique (ell verification : Nat) [NeZero ell] (left right : List (List Int))
    (hl : RowsSpec (RingHom.id Int) ell verification left) (hr : RowsSpec (RingHom.id Int) ell verification right) : left=right := by
  have shape : left.length=right.length := hl.1.trans hr.1.symm
  apply List.ext_getElem shape
  intro i a b
  have size := hl.1
  have stage : i ≤ ell+1 := by omega
  have l := hl.2 i stage
  have r := hr.2 i stage
  have rows : left.getD i []=right.getD i [] := by
    apply List.ext_getElem (l.1.trans r.1.symm)
    intro n c d
    have equal : (left.getD i []).getD n 0=(right.getD i []).getD n 0 := (l.2 n).trans (r.2 n).symm
    simpa only [List.getD_eq_getElem _ _ c,List.getD_eq_getElem _ _ d] using equal
  simpa only [List.getD_eq_getElem _ _ a,List.getD_eq_getElem _ _ b] using rows

theorem modular_rows_unique (ell verification p : Nat) [NeZero ell] (left right : List (List Int))
    (hl : RowsSpec (Int.castRingHom (ZMod p)) ell verification left)
    (hr : RowsSpec (Int.castRingHom (ZMod p)) ell verification right)
    (cl : ∀ i ≤ ell+1,SEAEtaNewtonCanonical.Canonical p (left.getD i []))
    (cr : ∀ i ≤ ell+1,SEAEtaNewtonCanonical.Canonical p (right.getD i [])) : left=right := by
  have shape : left.length=right.length := hl.1.trans hr.1.symm
  apply List.ext_getElem shape
  intro i a b
  have size := hl.1
  have stage : i ≤ ell+1 := by omega
  have l := hl.2 i stage
  have r := hr.2 i stage
  have rows : left.getD i []=right.getD i [] :=
    SEAEtaNewtonCanonical.canonical_rows_eq p _ _ (cl i stage) (cr i stage) (l.1.trans r.1.symm)
      (fun n _ => (l.2 n).trans (r.2 n).symm)
  simpa only [List.getD_eq_getElem _ _ a,List.getD_eq_getElem _ _ b] using rows

theorem integer_host_order_agreement (left right : Context) (leftRoute rightRoute : Route)
    (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (hl : left.modulus=none) (hr : right.modulus=none) :
    outputs left leftRoute ell verification=outputs right rightRoute ell verification :=
  integer_rows_unique ell verification _ _ (integer_outputs left leftRoute ell verification hl)
    (integer_outputs right rightRoute ell verification hr)

theorem modular_host_order_agreement (left right : Context) (leftRoute rightRoute : Route)
    (ell verification p : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (hl : left.modulus=some p) (hr : right.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) :
    outputs left leftRoute ell verification=outputs right rightRoute ell verification :=
  modular_rows_unique ell verification p _ _ (modular_outputs left leftRoute ell verification p hl units)
    (modular_outputs right rightRoute ell verification p hr units)
    (modular_outputs_canonical left leftRoute ell verification p hl units)
    (modular_outputs_canonical right rightRoute ell verification p hr units)

end Cryptopals.SEAEtaNewtonCoreResults
