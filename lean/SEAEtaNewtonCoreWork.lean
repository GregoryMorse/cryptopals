import SEAEtaNewtonPolynomialInputs
import SEAEtaNewtonHistoryBounds

set_option autoImplicit false

/-! Both complete eta Newton/extraction cores. Original weighted sums and
j-basis preparation are paid once, before either order. Internal first
failure branches retain all earlier work and skip subsequent processing.
Budget lists erase all computed values and retain original weights only. -/
namespace Cryptopals.SEAEtaNewtonCoreWork

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open SEAEtaNewtonSourceInputs SEAEtaNewtonSourceExtraction SEAEtaNewtonPolynomialInputs

def forgetValues (inputs : List SEAEtaExtractionRows.Input) : List SEAEtaExtractionRows.Input :=
  inputs.map (fun input => ⟨[],input.weight⟩)

def weights (ell : Nat) : List SEAEtaExtractionRows.Input :=
  List.ofFn (fun i : Fin (ell+2) => ⟨[],pole ell i⟩)

def seriesInputs (context : Context) (ell verification : Nat) : List SEAEtaExtractionRows.Input :=
  List.ofFn (fun i : Fin (ell+2) => ⟨normInput context ell verification i,pole ell i⟩)

def seriesExtraction (context : Context) (ell verification : Nat) : SEAEtaExtractionRows.Report :=
  SEAEtaExtractionRows.compute context (basis context ell verification) (precision ell verification)
    (seriesInputs context ell verification)

def polynomialNewton (context : Context) (ell verification : Nat) : SEAEtaNewtonLoop.Report :=
  SEAEtaNewtonLoop.compute context .polynomial (polynomialConfig context ell verification)
    (polynomialSums context ell verification)

def seriesInputBits (context : Context) (ell verification : Nat) : Nat :=
  coefficientBits context (config context ell verification) (ell+1)

def seriesExtractionBudget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaExtractionRows.entryBudget context (precision ell verification) (seriesInputBits context ell verification)
    (basisBits context ell verification) (weights ell)

def polynomialExtractionBudget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaExtractionRows.entryBudget context (precision ell verification) (SEAEtaPowerSumsWork.matrixBits context ell verification)
    (basisBits context ell verification) (weights ell)

inductive Phase where
  | newton
  | extraction

structure Report where
  rows : Option (List (List Int))
  failure : Option (Phase×(Nat×Nat))
  work : Nat

def prepareWork (context : Context) (ell verification : Nat) : Nat :=
  (SEAEtaPowerSumsWork.compute context ell verification).work+
    (SEAEtaJBasisWork.compute context (precision ell verification) (SEAEtaParameters.sourceV ell)).work

def compute (context : Context) (route : Route) (ell verification : Nat) : Report :=
  let prepared := SEAEtaPowerSumsWork.compute context ell verification
  let jBasis := SEAEtaJBasisWork.compute context (precision ell verification) (SEAEtaParameters.sourceV ell)
  let cachedSums : Nat→List Int := fun i => prepared.rows.getD i []
  let cachedBasis : Nat→Nat→Int := fun d n => (jBasis.rows.getD d []).getD n 0
  let paid := prepared.work+jBasis.work
  match route with
  | .series =>
      let n := SEAEtaNewtonLoop.compute context .series (config context ell verification) cachedSums
      match n.failure with
      | some site => ⟨none,some (.newton,site),paid+n.work+1⟩
      | none =>
          let inputs := List.ofFn (fun i : Fin (ell+2) =>
            SEAEtaExtractionRows.Input.mk (n.history i) (pole ell i))
          let e := SEAEtaExtractionRows.compute context cachedBasis (precision ell verification) inputs
          ⟨e.rows,e.failure.map (fun site => (.extraction,site)),paid+n.work+e.work+3⟩
  | .polynomial =>
      let inputs := List.ofFn (fun i : Fin (ell+2) =>
        SEAEtaExtractionRows.Input.mk (cachedSums i) (pole ell i))
      let e := SEAEtaExtractionRows.compute context cachedBasis (precision ell verification) inputs
      match e.failure with
      | some site => ⟨none,some (.extraction,site),paid+e.work+1⟩
      | none =>
          let rows := e.rows.getD []
          let n := SEAEtaNewtonLoop.compute context .polynomial (polynomialConfig context ell verification)
            (fun i => rows.getD i [])
          match n.failure with
          | some site => ⟨none,some (.newton,site),paid+e.work+n.work+1⟩
          | none => ⟨some (SEAEtaNewtonLoop.matrix n),none,paid+e.work+n.work+3⟩

theorem series_core_view (context : Context) (ell verification : Nat) :
    compute context .series ell verification=
      match (newton context ell verification).failure with
      | some site => ⟨none,some (.newton,site),prepareWork context ell verification+(newton context ell verification).work+1⟩
      | none => ⟨(seriesExtraction context ell verification).rows,
          (seriesExtraction context ell verification).failure.map (fun site => (.extraction,site)),
          prepareWork context ell verification+(newton context ell verification).work+
            (seriesExtraction context ell verification).work+3⟩ := rfl

theorem polynomial_core_view (context : Context) (ell verification : Nat) :
    compute context .polynomial ell verification=
      match (extraction context ell verification).failure with
      | some site => ⟨none,some (.extraction,site),prepareWork context ell verification+(extraction context ell verification).work+1⟩
      | none =>
          match (polynomialNewton context ell verification).failure with
          | some site => ⟨none,some (.newton,site),prepareWork context ell verification+
              (extraction context ell verification).work+(polynomialNewton context ell verification).work+1⟩
          | none => ⟨some (SEAEtaNewtonLoop.matrix (polynomialNewton context ell verification)),none,
              prepareWork context ell verification+(extraction context ell verification).work+
                (polynomialNewton context ell verification).work+3⟩ := rfl

def prepareBudget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaPowerSumsWork.budget context ell verification+
    SEAEtaJBasisWork.budget context (precision ell verification) (SEAEtaParameters.sourceV ell)

def budget (context : Context) (route : Route) (ell verification : Nat) : Nat :=
  prepareBudget context ell verification+4+
    match route with
    | .series => SEAEtaNewtonLoop.budget context .series (config context ell verification)+seriesExtractionBudget context ell verification
    | .polynomial => polynomialExtractionBudget context ell verification+
        SEAEtaNewtonLoop.budget context .polynomial (polynomialConfig context ell verification)

theorem budget_forgets_run_values (context : Context) (precision total inputBits basisBits : Nat)
    (inputs : List SEAEtaExtractionRows.Input) (index : Nat) :
    SEAEtaExtractionRows.budget context precision total inputBits basisBits inputs index=
      SEAEtaExtractionRows.budget context precision total inputBits basisBits (forgetValues inputs) index := by
  induction inputs generalizing index with
  | nil => rfl
  | cons input rest ih => simp only [forgetValues,List.map_cons,SEAEtaExtractionRows.budget,ih]

theorem budget_forgets_values (context : Context) (precision inputBits basisBits : Nat)
    (inputs : List SEAEtaExtractionRows.Input) :
    SEAEtaExtractionRows.entryBudget context precision inputBits basisBits inputs=
      SEAEtaExtractionRows.entryBudget context precision inputBits basisBits (forgetValues inputs) := by
  unfold SEAEtaExtractionRows.entryBudget
  rw [show (forgetValues inputs).length=inputs.length by simp only [forgetValues,List.length_map]]
  rw [budget_forgets_run_values]

theorem series_weights (context : Context) (ell verification : Nat) :
    forgetValues (seriesInputs context ell verification)=weights ell := by
  rw [forgetValues,seriesInputs,List.map_ofFn]
  rfl

theorem trace_weights (context : Context) (ell verification : Nat) :
    forgetValues (traceInputs context ell verification)=weights ell := by
  rw [forgetValues,traceInputs,List.map_ofFn]
  rfl

theorem prepare_cost (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    prepareWork context ell verification ≤ prepareBudget context ell verification := by
  exact Nat.add_le_add (SEAEtaPowerSumsWork.complete_cost context ell verification positive)
    (SEAEtaJBasisWork.complete_cost context (precision ell verification) (SEAEtaParameters.sourceV ell)
      (SEAEtaParameterBounds.precision_positive ell verification))

theorem series_inputs_bounded (context : Context) (ell verification : Nat) (positive : 0 < ell)
    (accepted : (newton context ell verification).failure=none) :
    SEAEtaExtractionRows.InputsBounded (seriesInputs context ell verification) (precision ell verification)
      (SEAEtaParameters.sourceV ell) (seriesInputBits context ell verification) := by
  have history := SEAEtaNewtonHistoryBounds.complete_history context .series (config context ell verification)
    (sums context ell verification) (selected_domain context ell verification positive) (sources_bounded context ell verification positive)
  have count := (SEAEtaNewtonLoopCounts.complete_success_counts context .series _ _ accepted).1
  intro input member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have stage : (i : Nat) ≤ ell+1 := by omega
  have before : (i : Nat) < (newton context ell verification).completed := by
    change (newton context ell verification).completed=(ell+1)+1 at count
    omega
  refine ⟨history.2 i before,selected_weights context ell verification i positive stage,?_⟩
  exact bounded_mono _ _ _ (history.1 i before)
    (SEAEtaNewtonHistoryBounds.coefficient_height_mono context (config context ell verification) i (ell+1) stage)

theorem series_extraction_cost (context : Context) (ell verification : Nat) (positive : 0 < ell)
    (accepted : (newton context ell verification).failure=none) :
    (seriesExtraction context ell verification).work ≤ seriesExtractionBudget context ell verification := by
  have bounded := SEAEtaExtractionRows.complete_entry_cost context (basis context ell verification)
    (precision ell verification) (SEAEtaParameters.sourceV ell) (seriesInputBits context ell verification)
    (basisBits context ell verification) (seriesInputs context ell verification)
    (by change SEAEtaParameters.sourceV ell < SEAEtaParameterBounds.precision ell verification
        have := SEAEtaParameterBounds.precision_covers ell verification; omega)
    (series_inputs_bounded context ell verification positive accepted)
    (fun degree reached n _ => SEAEtaExtractionBasis.original_input_bounds context _ _ degree n
      (SEAEtaParameterBounds.precision_positive ell verification) reached)
  rw [budget_forgets_values,series_weights] at bounded
  exact bounded

theorem polynomial_extraction_cost (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    (extraction context ell verification).work ≤ polynomialExtractionBudget context ell verification := by
  have bounded := complete_extraction_cost context ell verification positive
  dsimp only [extractionBudget] at bounded
  rw [budget_forgets_values,trace_weights] at bounded
  exact bounded

theorem series_cost (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    (compute context .series ell verification).work ≤ budget context .series ell verification := by
  have prepared := prepare_cost context ell verification positive
  have priced := complete_newton_cost context .series ell verification positive
  change (newton context ell verification).work ≤ _ at priced
  cases failed : (newton context ell verification).failure with
  | some site =>
      rw [series_core_view,failed]
      change prepareWork context ell verification+(newton context ell verification).work+1 ≤ _
      dsimp only [budget]
      omega
  | none =>
      have extracted := series_extraction_cost context ell verification positive failed
      rw [series_core_view,failed]
      change prepareWork context ell verification+(newton context ell verification).work+
        (seriesExtraction context ell verification).work+3 ≤ _
      dsimp only [budget]
      omega

theorem polynomial_cost (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    (compute context .polynomial ell verification).work ≤ budget context .polynomial ell verification := by
  have prepared := prepare_cost context ell verification positive
  have extracted := polynomial_extraction_cost context ell verification positive
  cases rejected : (extraction context ell verification).failure with
  | some site =>
      rw [polynomial_core_view,rejected]
      change prepareWork context ell verification+(extraction context ell verification).work+1 ≤ _
      dsimp only [budget]
      omega
  | none =>
      have priced := complete_newton_cost_after_extraction context ell verification positive rejected
      change (polynomialNewton context ell verification).work ≤ _ at priced
      cases failed : (polynomialNewton context ell verification).failure with
      | some site =>
          rw [polynomial_core_view,rejected,failed]
          change prepareWork context ell verification+(extraction context ell verification).work+
            (polynomialNewton context ell verification).work+1 ≤ _
          dsimp only [budget]
          omega
      | none =>
          rw [polynomial_core_view,rejected,failed]
          change prepareWork context ell verification+(extraction context ell verification).work+
            (polynomialNewton context ell verification).work+3 ≤ _
          dsimp only [budget]
          omega

theorem complete_cost (context : Context) (route : Route) (ell verification : Nat) (positive : 0 < ell) :
    (compute context route ell verification).work ≤ budget context route ell verification := by
  cases route
  · exact series_cost context ell verification positive
  · exact polynomial_cost context ell verification positive

end Cryptopals.SEAEtaNewtonCoreWork
