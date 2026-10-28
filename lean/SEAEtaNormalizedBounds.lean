import SEAEtaNewtonCoreResults
import SEAEtaNormalizeWork

set_option autoImplicit false

/-! Original-parameter height, width and complete postprocessing bounds.
The actual source norm and shared recovery-order theorem derive every
incoming envelope; no successful output transcript is supplied. -/
namespace Cryptopals.SEAEtaNormalizedBounds

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonSourceInputs
open SEAEtaNewtonSourceExtraction SEAEtaNewtonPolynomialInputs SEAEtaNewtonCoreResults


def width (ell : Nat) : Nat := SEAEtaParameters.sourceV ell+1
def bits (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaExtractionBounds.bits context (SEAEtaNewtonCoreWork.seriesInputBits context ell verification)
    (basisBits context ell verification) (width ell)
def budget (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaNormalizeWork.budget (ell+2) (width ell) (bits context ell verification)

theorem outputs_eq_norm (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    outputs context route ell verification=normRows context ell verification := by
  cases mode : context.modulus with
  | none => exact integer_host_order_agreement context context route .series ell verification mode mode
  | some p => exact modular_host_order_agreement context context route .series ell verification p mode mode (admissible p mode)

theorem source_length (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (outputs context route ell verification).length=ell+2 := by
  rw [outputs_eq_norm context route ell verification admissible]
  exact List.length_ofFn

theorem source_shape (context : Context) (route : Route) (ell verification i : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) (stage : i ≤ ell+1) :
    ((outputs context route ell verification).getD i []).length=pole ell i+1 := by
  cases mode : context.modulus with
  | none => exact ((integer_outputs context route ell verification mode).2 i stage).1
  | some p => exact ((modular_outputs context route ell verification p mode (admissible p mode)).2 i stage).1

theorem norm_row_bounds (context : Context) (ell verification i : Nat)
    [NeZero ell] (admissible : Admissible context ell) (stage : i ≤ ell+1) :
    Bounded (normRow context ell verification i).candidate (bits context ell verification) := by
  have prepared := SEAEtaNewtonCoreWork.series_inputs_bounded context ell verification (NeZero.pos ell)
    (series_newton_accepts context ell verification admissible)
  have member : (⟨normInput context ell verification i,pole ell i⟩ : SEAEtaExtractionRows.Input)∈
      SEAEtaNewtonCoreWork.seriesInputs context ell verification := by
    exact List.mem_ofFn.mpr ⟨⟨i,by omega⟩,rfl⟩
  have input := prepared _ member
  have enough : pole ell i < precision ell verification :=
    SEAEtaParameterBounds.weight_inside ell verification i (NeZero.pos ell) stage
  have candidates := SEAEtaExtractionRowWork.candidate_bounds context (normInput context ell verification i)
    (basis context ell verification) (precision ell verification) (pole ell i)
    (SEAEtaNewtonCoreWork.seriesInputBits context ell verification) (basisBits context ell verification)
    enough input.2.2 (fun degree within n _ =>
      SEAEtaExtractionBasis.original_input_bounds context _ _ degree n
        (SEAEtaParameterBounds.precision_positive ell verification) (within.trans input.2.1))
  apply SEASeriesPowerSchedule.bounded_mono _ _ _ candidates
  exact SEAEtaExtractionBounds.bits_mono context _ _ _ _ (Nat.succ_le_succ input.2.1)

theorem original_input_bounds (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    SEAEtaNormalizeWork.InputsBounded (outputs context route ell verification) (width ell) (bits context ell verification) := by
  intro row member
  rw [outputs_eq_norm context route ell verification admissible] at member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have stage : (i : Nat) ≤ ell+1 := by omega
  refine ⟨?_,norm_row_bounds context ell verification i admissible stage⟩
  change (normRow context ell verification i).candidate.length ≤ SEAEtaParameters.sourceV ell+1
  have shape := SEAEtaExtractionRowWork.candidate_length context (normInput context ell verification i)
    (basis context ell verification) (precision ell verification) (pole ell i)
  change (normRow context ell verification i).candidate.length=pole ell i+1 at shape
  rw [shape]
  exact Nat.succ_le_succ (SEAEtaParameterBounds.weight_bound ell i (NeZero.pos ell) stage)

theorem complete_normalization_cost (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (SEAEtaNormalizeWork.compute (outputs context route ell verification)).work ≤ budget context ell verification := by
  have cost := SEAEtaNormalizeWork.complete_cost _ _ _ (original_input_bounds context route ell verification admissible)
  rw [source_length context route ell verification admissible] at cost
  exact cost

end Cryptopals.SEAEtaNormalizedBounds
