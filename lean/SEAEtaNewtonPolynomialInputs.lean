import SEAEtaNewtonSourceExtraction
import SEAEtaExtractionRows

set_option autoImplicit false

/-! The polynomial-first Newton cache is the actual completed extraction.
Accepted-cache coupling is an internal branch interface. Complete eta
inputs prove that acceptance separately; no supplied coefficient matrix
or output height enters the cost. Positive rows have tight slope C+B+1. -/
namespace Cryptopals.SEAEtaNewtonPolynomialInputs

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout SEAEtaNewtonGeneration
open SEAEtaNewtonSourceInputs SEAEtaNewtonSourceExtraction

def traceInputs (context : Context) (ell verification : Nat) : List SEAEtaExtractionRows.Input :=
  List.ofFn (fun i : Fin (ell+2) => ⟨sums context ell verification i,pole ell i⟩)

def extraction (context : Context) (ell verification : Nat) : SEAEtaExtractionRows.Report :=
  SEAEtaExtractionRows.compute context (basis context ell verification) (precision ell verification)
    (traceInputs context ell verification)

def outputRows (context : Context) (ell verification : Nat) : List (List Int) :=
  (extraction context ell verification).rows.getD []

def polynomialSums (context : Context) (ell verification stage : Nat) : List Int :=
  (outputRows context ell verification).getD stage []

def basisBits (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaJBasisWork.commonBits context (precision ell verification) (SEAEtaParameters.sourceV ell)

def polynomialConfig (context : Context) (ell verification : Nat) : Config :=
  { config context ell verification with sourceBits := sourceSlope context ell verification+basisBits context ell verification+1 }

def extractionBudget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaExtractionRows.entryBudget context (precision ell verification)
    (SEAEtaPowerSumsWork.matrixBits context ell verification) (basisBits context ell verification)
    (traceInputs context ell verification)

theorem input_count (context : Context) (ell verification : Nat) :
    (traceInputs context ell verification).length=ell+2 := List.length_ofFn

theorem selected_polynomial_domain (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    Domain (polynomialConfig context ell verification) := selected_domain context ell verification positive

theorem trace_inputs_bounded (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    SEAEtaExtractionRows.InputsBounded (traceInputs context ell verification) (precision ell verification)
      (SEAEtaParameters.sourceV ell) (SEAEtaPowerSumsWork.matrixBits context ell verification) := by
  intro input member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have stage : (i : Nat) ≤ ell+1 := by omega
  refine ⟨row_length context ell verification i stage,selected_weights context ell verification i positive stage,?_⟩
  have inside : (i : Nat) < (SEAEtaPowerSumsWork.compute context ell verification).rows.length := by
    rw [SEAEtaPowerSumsWork.row_count]
    exact i.isLt
  change Bounded (sums context ell verification i) _
  rw [sums,List.getD_eq_getElem _ _ inside]
  exact SEAEtaPowerSumsWork.every_row_bounds context ell verification positive _ (List.getElem_mem inside)

theorem complete_extraction_cost (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    (extraction context ell verification).work ≤ extractionBudget context ell verification := by
  apply SEAEtaExtractionRows.complete_entry_cost context _ _ _ _ _ _
    (by change SEAEtaParameters.sourceV ell < SEAEtaParameterBounds.precision ell verification
        have := SEAEtaParameterBounds.precision_covers ell verification; omega)
    (trace_inputs_bounded context ell verification positive)
  intro degree reached n _
  exact SEAEtaExtractionBasis.original_input_bounds context _ _ degree n
    (SEAEtaParameterBounds.precision_positive ell verification) reached

theorem cache_coupling (context : Context) (ell verification : Nat)
    (accepted : (extraction context ell verification).failure=none) :
    (extraction context ell verification).rows=
      some (List.ofFn (fun i : Fin (ell+2) => (traceRow context ell verification i).candidate)) := by
  have all := (SEAEtaExtractionRows.accepted_iff context (basis context ell verification)
    (precision ell verification) (traceInputs context ell verification).length (traceInputs context ell verification) 0).mp accepted
  have made := (SEAEtaExtractionRows.accepted_rows context (basis context ell verification)
    (precision ell verification) (traceInputs context ell verification).length (traceInputs context ell verification) 0 all).1
  change (extraction context ell verification).rows=_ at made
  rw [made,traceInputs,List.map_ofFn]
  rfl

theorem cache_length (context : Context) (ell verification : Nat)
    (accepted : (extraction context ell verification).failure=none) :
    (outputRows context ell verification).length=ell+2 := by
  rw [outputRows,cache_coupling context ell verification accepted]
  exact List.length_ofFn

theorem cache_row (context : Context) (ell verification stage : Nat)
    (accepted : (extraction context ell verification).failure=none) (reached : stage ≤ ell+1) :
    polynomialSums context ell verification stage=(traceRow context ell verification stage).candidate := by
  rw [polynomialSums,outputRows,cache_coupling context ell verification accepted]
  rw [Option.getD_some,List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; omega)]
  exact List.getElem_ofFn _

theorem row_shape (context : Context) (ell verification stage : Nat)
    (accepted : (extraction context ell verification).failure=none) (reached : stage ≤ ell+1) :
    (polynomialSums context ell verification stage).length=pole ell stage+1 := by
  rw [cache_row context ell verification stage accepted reached]
  exact SEAEtaExtractionRowWork.candidate_length context _ _ _ _

theorem positive_row_bits (context : Context) (ell verification stage : Nat) (positive : 0 < ell)
    (stagePositive : 0 < stage) (reached : stage ≤ ell+1)
    (accepted : (extraction context ell verification).failure=none) :
    Bounded (polynomialSums context ell verification stage)
      (sourceBits context (polynomialConfig context ell verification) stage) := by
  rw [cache_row context ell verification stage accepted reached]
  change Bounded (SEAEtaExtractionRowWork.compute context (sums context ell verification stage)
    (basis context ell verification) (precision ell verification) (pole ell stage)).candidate
    (sourceBits context (polynomialConfig context ell verification) stage)
  have bounded := SEAEtaExtractionRowWork.candidate_bounds context (sums context ell verification stage)
    (basis context ell verification) (precision ell verification) (pole ell stage)
    (sourceBits context (config context ell verification) stage) (basisBits context ell verification)
    (SEAEtaParameterBounds.weight_inside ell verification stage positive reached)
    (row_bits context ell verification stage positive stagePositive reached)
    (fun degree within n _ => SEAEtaExtractionBasis.original_input_bounds context _ _ degree n
      (SEAEtaParameterBounds.precision_positive ell verification)
      (within.trans (selected_weights context ell verification stage positive reached)))
  cases mode : context.modulus with
  | none =>
      have width := positive_weight_width context ell verification stage positive stagePositive
      change pole ell stage+1 ≤ stage at width
      have scaled := Nat.mul_le_mul_right (basisBits context ell verification+1) width
      have envelope : stage*sourceSlope context ell verification+
          (pole ell stage+1)*(basisBits context ell verification+1) ≤
          stage*(sourceSlope context ell verification+basisBits context ell verification+1) := by
        calc
          _ ≤ stage*sourceSlope context ell verification+stage*(basisBits context ell verification+1) :=
            Nat.add_le_add_left scaled _
          _ = _ := by ring
      simp only [sourceBits,config,SEAEtaExtractionBounds.bits,mode] at bounded
      exact bounded_mono _ _ _ bounded (by simpa only [sourceBits,polynomialConfig,mode] using envelope)
  | some p =>
      simpa only [sourceBits,config,polynomialConfig,SEAEtaExtractionBounds.bits,mode,Nat.max_self] using bounded

theorem polynomial_sources_bounded (context : Context) (ell verification : Nat) (positive : 0 < ell)
    (accepted : (extraction context ell verification).failure=none) :
    SourcesBounded context (polynomialConfig context ell verification) (polynomialSums context ell verification) := by
  intro stage stagePositive reached
  exact positive_row_bits context ell verification stage positive stagePositive reached accepted

theorem complete_newton_cost_after_extraction (context : Context) (ell verification : Nat) (positive : 0 < ell)
    (accepted : (extraction context ell verification).failure=none) :
    (SEAEtaNewtonLoop.compute context .polynomial (polynomialConfig context ell verification)
      (polynomialSums context ell verification)).work ≤ SEAEtaNewtonLoop.budget context .polynomial
        (polynomialConfig context ell verification) :=
  SEAEtaNewtonLoop.complete_cost context .polynomial _ _ (selected_polynomial_domain context ell verification positive)
    (polynomial_sources_bounded context ell verification positive accepted)

theorem actual_extraction_accepted (context : Context) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] : (extraction context ell verification).failure=none := by
  apply (SEAEtaExtractionRows.accepted_iff context (basis context ell verification)
    (precision ell verification) (traceInputs context ell verification).length (traceInputs context ell verification) 0).mpr
  intro input member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have stage : (i : Nat) ≤ ell+1 := by omega
  cases mode : context.modulus with
  | none => exact integer_trace_accepted context ell verification i mode stage
  | some p => exact modular_trace_accepted context ell verification i p mode stage

end Cryptopals.SEAEtaNewtonPolynomialInputs
