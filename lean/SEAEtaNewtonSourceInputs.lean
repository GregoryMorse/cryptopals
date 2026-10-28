import SEAEtaNewtonLoop
import SEAEtaNewtonLoopCounts
import SEAEtaPowerSumsSemantics

set_option autoImplicit false

/-! Newton inputs are the actual pre-Newton eta matrix. Source-row heights,
allocated/native indices and both layout domains follow from the original
eta parameters. No matrix entries or reached heights are supplied. -/
namespace Cryptopals.SEAEtaNewtonSourceInputs

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout SEAEtaNewtonGeneration

def sums (context : Context) (ell verification stage : Nat) : List Int :=
  (SEAEtaPowerSumsWork.compute context ell verification).rows.getD stage []

def sourceSlope (context : Context) (ell verification : Nat) : Nat :=
  SEAEtaPowerSumsBounds.integerSlope context ell (SEAEtaParameters.sourceS ell)
    (SEAEtaParameterBounds.precision ell verification)
    (SEAEtaPowerSumsWork.unitBits context ell verification)
    (SEAEtaPowerSumsWork.reciprocalBits context ell verification)

def config (context : Context) (ell verification : Nat) : Config :=
  ⟨ell,SEAEtaParameters.sourceV ell,SEAEtaParameterBounds.precision ell verification,
    ell+1,sourceSlope context ell verification⟩

theorem selected_domain (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    Domain (config context ell verification) := by
  refine ⟨positive,?_,?_⟩
  · change 2 ≤ SEAEtaParameters.sourceV ell+2+verification
    omega
  · intro i reached
    exact Nat.succ_le_of_lt (SEAEtaParameterBounds.weight_inside ell verification i positive reached)

theorem selected_weights (context : Context) (ell verification i : Nat)
    (positive : 0 < ell) (reached : i ≤ ell+1) :
    weight (config context ell verification) i ≤ SEAEtaParameters.sourceV ell :=
  SEAEtaParameterBounds.weight_bound ell i positive reached

theorem positive_weight_width (context : Context) (ell verification i : Nat)
    (positive : 0 < ell) (stage : 0 < i) :
    weight (config context ell verification) i+1 ≤ i := by
  have small := SEAEtaParameterBounds.v_lt ell positive
  have product := Nat.mul_lt_mul_of_pos_left small stage
  have divided : i*SEAEtaParameters.sourceV ell/ell < i :=
    (Nat.div_lt_iff_lt_mul positive).mpr (by simpa only [Nat.mul_comm] using product)
  exact Nat.succ_le_of_lt divided

theorem source_cache_length (context : Context) (ell verification : Nat) :
    (SEAEtaPowerSumsWork.compute context ell verification).rows.length=
      (config context ell verification).stages+1 := SEAEtaPowerSumsWork.row_count context ell verification

theorem positive_row (context : Context) (ell verification stage : Nat)
    (positive : 0 < stage) (reached : stage ≤ ell+1) :
    sums context ell verification stage=
      (SEAEtaPowerSumsLoop.row context
        (SEAEtaQuotientWork.compute context ell (SEAEtaParameters.sourceS ell)
          (SEAEtaParameterBounds.precision ell verification)).unit
        (SEAEtaQuotientWork.compute context ell (SEAEtaParameters.sourceS ell)
          (SEAEtaParameterBounds.precision ell verification)).reciprocal
        ell (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell)
        (SEAEtaParameterBounds.precision ell verification) stage).values := by
  obtain ⟨k,rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : stage≠0)
  rw [sums,SEAEtaPowerSumsWork.rows_erasure,SEAEtaPowerSumsLoop.rows,List.getD_cons_succ]
  rw [List.getD_eq_getElem _ _ (by simp only [List.length_map,List.length_range]; omega)]
  simp only [List.getElem_map,List.getElem_range]

theorem row_length (context : Context) (ell verification stage : Nat) (reached : stage ≤ ell+1) :
    (sums context ell verification stage).length=SEAEtaParameterBounds.precision ell verification := by
  have inside : stage < (SEAEtaPowerSumsWork.compute context ell verification).rows.length := by
    rw [SEAEtaPowerSumsWork.row_count]
    omega
  rw [sums,List.getD_eq_getElem _ _ inside]
  exact SEAEtaPowerSumsWork.every_row_length context ell verification _ (List.getElem_mem inside)

theorem row_bits (context : Context) (ell verification stage : Nat) (positive : 0 < ell)
    (stagePositive : 0 < stage) (reached : stage ≤ ell+1) :
    Bounded (sums context ell verification stage)
      (sourceBits context (config context ell verification) stage) := by
  rw [positive_row context ell verification stage stagePositive reached]
  have hp := SEAEtaParameterBounds.precision_positive ell verification
  have hu := SEAEtaQuotientWork.unit_bounds context ell (SEAEtaParameters.sourceS ell) _ positive hp
  have hr := SEAEtaQuotientWork.reciprocal_bounds context ell (SEAEtaParameters.sourceS ell) _ positive hp
  have bounded := SEAEtaPowerSumsLoop.row_bounds context _ _ ell (SEAEtaParameters.sourceS ell)
    (SEAEtaParameters.sourceV ell) (SEAEtaParameterBounds.precision ell verification)
    (SEAEtaPowerSumsWork.unitBits context ell verification)
    (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage hu hr
  cases mode : context.modulus with
  | none =>
      have linear := SEAEtaPowerSumsBounds.integer_row_linear context ell (SEAEtaParameters.sourceS ell)
        (SEAEtaParameterBounds.precision ell verification) (SEAEtaPowerSumsWork.unitBits context ell verification)
        (SEAEtaPowerSumsWork.reciprocalBits context ell verification) stage mode
        (SEAEtaParameters.source_s_positive ell) stagePositive
      exact bounded_mono _ _ _ bounded (by simpa only [sourceBits,config,sourceSlope,mode] using linear)
  | some p =>
      simpa only [sourceBits,config,mode,SEAEtaPowerSumsLoop.rowBits,outputBits] using bounded

theorem sources_bounded (context : Context) (ell verification : Nat) (positive : 0 < ell) :
    SourcesBounded context (config context ell verification) (sums context ell verification) := by
  intro stage stagePositive reached
  exact row_bits context ell verification stage positive stagePositive reached

theorem complete_newton_cost (context : Context) (route : Route) (ell verification : Nat)
    (positive : 0 < ell) :
    (SEAEtaNewtonLoop.compute context route (config context ell verification) (sums context ell verification)).work ≤
      SEAEtaNewtonLoop.budget context route (config context ell verification) :=
  SEAEtaNewtonLoop.complete_cost context route _ _ (selected_domain context ell verification positive)
    (sources_bounded context ell verification positive)

theorem original_native_domain (context : Context) (route : Route) (ell verification i j k limit : Nat)
    (level : 3 ≤ ell) (stage : i ≤ ell+1) (within : j ≤ i)
    (cell : k < retained route (config context ell verification) i j)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    j < (SEAEtaPowerSumsWork.compute context ell verification).rows.length ∧
      i+1 ≤ limit ∧ j+1 ≤ limit ∧ target route (config context ell verification) i ≤ limit ∧
      retained route (config context ell verification) i j ≤ limit ∧
      k+shift route (config context ell verification) i j < target route (config context ell verification) i ∧
      k+shift route (config context ell verification) i j < limit ∧
      (i : Int)-(j : Int)=((i-j : Nat) : Int) := by
  have positive : 0 < ell := by omega
  have native := SEAEtaParameterBounds.native_temporaries ell verification i limit level stage room allocated
  have counters : (config context ell verification).stages+1 ≤ limit := native.2.2.2.1
  have precisionBound := (SEAEtaParameterBounds.prefix_inside ell verification positive).trans allocated
  have indices := SEAEtaNewtonLoopCounts.native_indices route (config context ell verification) i j k limit
    (selected_domain context ell verification positive) stage within cell counters precisionBound
  refine ⟨?_,indices⟩
  rw [SEAEtaPowerSumsWork.row_count]
  omega

end Cryptopals.SEAEtaNewtonSourceInputs
