import CurveGeneratorNewtonBounds
import CurveGeneratorDivisionPrices

set_option autoImplicit false
set_option Elab.async false

/-! Uniform price of every actual Newton stage and complete loop.
Generation, source-order accumulation, eager division and all failed-stage
administration are bounded before the original-input producer join. -/
namespace Cryptopals.CurveGeneratorNewtonPrices

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout
open CurveGeneratorNewtonBounds CurveGeneratorSeriesPrices CurveGeneratorDivisionPrices

def indexUnit (level precision stages : Nat) : Nat := (2*indexBitsCap level precision stages+1)^2
def generationRow (field level precision stages source : Nat) : Nat :=
  multiplyPrice field (sourceCap field stages source) (coefficientCap field precision stages source) precision+
    5*indexUnit level precision stages+18
def generationPrice (field level precision stages source : Nat) : Nat :=
  stages*generationRow field level precision stages source+indexUnit level precision stages+1
def accumulationPrice (field precision stages source : Nat) : Nat :=
  stages*precision*(SEAEtaNewtonSum.stepBudget (totalCap field precision stages source)+SEAEtaNewtonWrite.controlBudget precision)+
    stages*(SEAEtaNewtonWrite.finalBudget precision+8)+1+2*precision+4
def stagePrice (field level precision stages source : Nat) : Nat :=
  generationPrice field level precision stages source+accumulationPrice field precision stages source+
    2*indexUnit level precision stages+12+newtonPrice field precision (totalCap field precision stages source) stages.size
def loopRow (field level precision stages source : Nat) : Nat :=
  indexUnit level precision stages+4+stagePrice field level precision stages source+
    stages+1+indexUnit level precision stages+6
def loopPrice (field level precision stages source : Nat) : Nat :=
  stages*loopRow field level precision stages source+indexUnit level precision stages+1+2*precision+8

theorem controls_bound (context : Context) (config : Config) (field level precision stages source : Nat)
    (sized : Sized context config field level precision stages source) :
    SEAEtaNewtonLayout.controlBudget config ≤ 5*indexUnit level precision stages+18 ∧
      SEAEtaNewtonLayout.finalBudget config ≤ indexUnit level precision stages+1 := by
  have bits := index_bound context config field level precision stages source sized
  constructor
  · unfold SEAEtaNewtonLayout.controlBudget indexUnit
    gcongr
  · unfold SEAEtaNewtonLayout.finalBudget indexUnit
    gcongr

theorem generation_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source index count start : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages)
    (positive : 0 < start) (range : start+count ≤ index+1) :
    SEAEtaNewtonGeneration.budget context route config index count start ≤
      count*generationRow field level precision stages source+indexUnit level precision stages+1 := by
  have control := controls_bound context config field level precision stages source sized
  induction count generalizing start with
  | zero => simpa only [SEAEtaNewtonGeneration.budget,Nat.zero_mul,Nat.zero_add] using control.2
  | succ count ih =>
      have term : start ≤ index := by omega
      have first := source_bound context config field level precision stages source start sized (by omega)
      have second := coefficient_bound context config field level precision stages source (index-start) sized (by omega)
      have retained : retained route config index start ≤ precision :=
        (Nat.sub_le _ _).trans ((target_inside route config index domain within).trans sized.precisionBound)
      have multiplied := multiply_bound context field _ _ _ _ _ _ sized.modulusBound first second retained
      have later := ih (start+1) (by omega) (by omega)
      simp only [SEAEtaNewtonGeneration.budget,Nat.add_mul,Nat.one_mul]
      unfold generationRow at later ⊢
      omega

theorem accumulation_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source index : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) :
    SEAEtaNewtonStageBounds.accumulationBudget context route config index index 1 ≤ accumulationPrice field precision stages source := by
  have targetBound := (target_inside route config index domain within).trans sized.precisionBound
  have count := within.trans sized.stageBound
  have cells := (SEAEtaNewtonStageBounds.cells_bound route config index index 1).trans (Nat.mul_le_mul count targetBound)
  have total := total_bound context config field level precision stages source index sized within
  have precisionBits := Nat.size_le_size targetBound
  have sum : SEAEtaNewtonSum.stepBudget (totalBits context config index) ≤ SEAEtaNewtonSum.stepBudget (totalCap field precision stages source) := by
    unfold SEAEtaNewtonSum.stepBudget
    gcongr
  have write : SEAEtaNewtonWrite.controlBudget (target route config index) ≤ SEAEtaNewtonWrite.controlBudget precision := by
    unfold SEAEtaNewtonWrite.controlBudget
    gcongr
  have final : SEAEtaNewtonWrite.finalBudget (target route config index) ≤ SEAEtaNewtonWrite.finalBudget precision := by
    unfold SEAEtaNewtonWrite.finalBudget
    gcongr
  have writes := Nat.mul_le_mul cells (Nat.add_le_add sum write)
  have controls := Nat.mul_le_mul count (Nat.add_le_add_right final 8)
  unfold SEAEtaNewtonStageBounds.accumulationBudget accumulationPrice
  omega

theorem stage_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source index : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) :
    SEAEtaNewtonStage.stageBudget context route config index ≤ stagePrice field level precision stages source := by
  have generation := generation_bound context route config field level precision stages source index index 1 domain sized within (by omega) (by omega)
  have count := Nat.mul_le_mul_right (generationRow field level precision stages source) (within.trans sized.stageBound)
  have accumulation := accumulation_bound context route config field level precision stages source index domain sized within
  have bits := index_bound context config field level precision stages source sized
  have setup : SEAEtaNewtonStage.setupBudget config ≤ 2*indexUnit level precision stages+12 := by
    unfold SEAEtaNewtonStage.setupBudget indexUnit
    gcongr
  have division := newton_bound context field _ _ _ _ _ _ sized.modulusBound
    ((target_inside route config index domain within).trans sized.precisionBound)
    (total_bound context config field level precision stages source index sized within) (Nat.size_le_size sized.stageBound)
  unfold SEAEtaNewtonStage.stageBudget stagePrice generationPrice
  omega

theorem loop_controls (context : Context) (config : Config) (field level precision stages source : Nat)
    (sized : Sized context config field level precision stages source) :
    SEAEtaNewtonLoop.controlBudget config ≤ indexUnit level precision stages+4 ∧
      SEAEtaNewtonLoop.appendBudget config ≤ stages+1+indexUnit level precision stages+6 ∧
      SEAEtaNewtonLoop.finalBudget config ≤ indexUnit level precision stages+1 := by
  have bits := index_bound context config field level precision stages source sized
  have count := sized.stageBound
  constructor
  · unfold SEAEtaNewtonLoop.controlBudget indexUnit
    gcongr
  constructor
  · unfold SEAEtaNewtonLoop.appendBudget indexUnit
    gcongr
  · unfold SEAEtaNewtonLoop.finalBudget indexUnit
    gcongr

theorem run_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source count index : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) (range : index+count ≤ config.stages+1) :
    SEAEtaNewtonLoop.runBudget context route config count index ≤
      count*loopRow field level precision stages source+indexUnit level precision stages+1 := by
  have control := loop_controls context config field level precision stages source sized
  induction count generalizing index with
  | zero => simpa only [SEAEtaNewtonLoop.runBudget,Nat.zero_mul,Nat.zero_add] using control.2.2
  | succ count ih =>
      have stage := stage_bound context route config field level precision stages source index domain sized (by omega)
      have later := ih (index+1) (by omega)
      simp only [SEAEtaNewtonLoop.runBudget,Nat.add_mul,Nat.one_mul]
      unfold loopRow at later ⊢
      omega

theorem loop_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) :
    SEAEtaNewtonLoop.budget context route config ≤ loopPrice field level precision stages source := by
  have run := run_bound context route config field level precision stages source config.stages 1 domain sized (by omega)
  have count := Nat.mul_le_mul_right (loopRow field level precision stages source) sized.stageBound
  have target := (target_inside route config 0 domain (by omega)).trans sized.precisionBound
  unfold SEAEtaNewtonLoop.budget loopPrice
  omega

end Cryptopals.CurveGeneratorNewtonPrices
