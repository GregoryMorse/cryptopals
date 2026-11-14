import CurveGeneratorSeedBounds

set_option autoImplicit false
set_option Elab.async false

/-! Raw Newton multiplication and total-prefix envelopes. The generic
resource interface is instantiated from actual parameter producers, not
from observed successful histories, at the original generator join. -/
namespace Cryptopals.CurveGeneratorNewtonBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaNewtonLayout

structure Sized (context : Context) (config : Config) (field level precision stages source : Nat) : Prop where
  modulusBound : modulusBits context ≤ field
  levelBound : config.ell ≤ level
  poleBound : config.v ≤ level
  precisionBound : config.precision ≤ precision
  stageBound : config.stages ≤ stages
  sourceBound : config.sourceBits ≤ source

def indexBitsCap (level precision stages : Nat) : Nat := (level+level+precision+stages+1).size+1
def sourceCap (field stages source : Nat) : Nat := stages*source+field
def coefficientCap (field precision stages source : Nat) : Nat :=
  1+stages*(source+precision.size+stages.size+1)+field
def totalCap (field precision stages source : Nat) : Nat :=
  stages*(source+precision.size+stages.size+1)+stages.size+field
def rawProductCap (field precision stages source : Nat) : Nat :=
  sourceCap field stages source+coefficientCap field precision stages source+precision.size

theorem index_bound (context : Context) (config : Config) (field level precision stages source : Nat)
    (sized : Sized context config field level precision stages source) :
    indexBits config ≤ indexBitsCap level precision stages := by
  have cap : cap config ≤ level+level+precision+stages+1 := by
    have a := sized.levelBound
    have b := sized.poleBound
    have c := sized.precisionBound
    have d := sized.stageBound
    unfold SEAEtaNewtonLayout.cap
    omega
  have bits := Nat.size_le_size cap
  unfold indexBits indexBitsCap
  omega

theorem source_bound (context : Context) (config : Config) (field level precision stages source index : Nat)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) :
    sourceBits context config index ≤ sourceCap field stages source := by
  have count := within.trans sized.stageBound
  have product := Nat.mul_le_mul count sized.sourceBound
  have modulus := sized.modulusBound
  cases mode : context.modulus with
  | none => simp only [sourceBits,mode]; unfold sourceCap; omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [sourceBits,mode]
      unfold sourceCap
      omega

theorem slope_bound (context : Context) (config : Config) (field level precision stages source : Nat)
    (sized : Sized context config field level precision stages source) :
    SEAEtaNewtonHeights.slope config.sourceBits config.precision config.stages ≤ source+precision.size+stages.size+1 := by
  have source := sized.sourceBound
  have precisionBits := Nat.size_le_size sized.precisionBound
  have stageBits := Nat.size_le_size sized.stageBound
  unfold SEAEtaNewtonHeights.slope
  omega

theorem coefficient_bound (context : Context) (config : Config) (field level precision stages source index : Nat)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) :
    coefficientBits context config index ≤ coefficientCap field precision stages source := by
  have product := Nat.mul_le_mul (within.trans sized.stageBound) (slope_bound context config field level precision stages source sized)
  have modulus := sized.modulusBound
  cases mode : context.modulus with
  | none => simp only [coefficientBits,SEAEtaNewtonHeights.coefficientBits,mode]; unfold coefficientCap; omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [coefficientBits,mode]
      unfold coefficientCap
      omega

theorem total_bound (context : Context) (config : Config) (field level precision stages source index : Nat)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) :
    totalBits context config index ≤ totalCap field precision stages source := by
  have product := Nat.mul_le_mul (within.trans sized.stageBound) (slope_bound context config field level precision stages source sized)
  have stageBits := Nat.size_le_size sized.stageBound
  have modulus := sized.modulusBound
  cases mode : context.modulus with
  | none => simp only [totalBits,productBits,mode]; unfold totalCap; omega
  | some p =>
      simp only [modulusBits,mode,Option.map_some,Option.getD_some] at modulus
      simp only [totalBits,productBits,mode]
      unfold totalCap
      omega

theorem multiplication_width_bound (context : Context) (route : Route) (config : Config)
    (field level precision stages source index term : Nat) (domain : Domain config)
    (sized : Sized context config field level precision stages source) (within : index ≤ config.stages) (termBound : term ≤ index) :
    SEASeriesMultiplyWork.width (sourceBits context config term) (coefficientBits context config (index-term))
      (retained route config index term) ≤ rawProductCap field precision stages source := by
  have first := source_bound context config field level precision stages source term sized (by omega)
  have second := coefficient_bound context config field level precision stages source (index-term) sized (by omega)
  have retained : retained route config index term ≤ precision :=
    (Nat.sub_le _ _).trans ((target_inside route config index domain within).trans sized.precisionBound)
  have bits := Nat.size_le_size retained
  unfold SEASeriesMultiplyWork.width rawProductCap
  omega

theorem raw_multiplication_prefix (context : Context) (route : Route) (config : Config) (sums previous : Nat → List Int)
    (field level precision stages source index term cell prefixCount : Nat)
    (domain : Domain config) (sized : Sized context config field level precision stages source)
    (within : index ≤ config.stages) (positive : 0 < term) (termBound : term ≤ index)
    (inside : cell < retained route config index term)
    (hs : SEAEtaNewtonGeneration.SourcesBounded context config sums)
    (hc : SEAEtaNewtonGeneration.HistoryBounded context config previous index) :
    (SEASeriesDotWork.run ((SEASeriesMultiplyWork.terms (sums term) (previous (index-term)) cell).take prefixCount) 0).value.natAbs.size ≤
      rawProductCap field precision stages source := by
  have product := SEASeriesMultiplyWork.partial_cell_bits (sums term) (previous (index-term))
    (sourceBits context config term) (coefficientBits context config (index-term)) (retained route config index term) cell prefixCount
    (hs term positive (by omega)) (hc (index-term) (by omega)) inside
  exact product.trans (multiplication_width_bound context route config field level precision stages source index term domain sized within termBound)

theorem raw_total_prefix (context : Context) (route : Route) (config : Config) (sums previous : Nat → List Int)
    (field level precision stages source index count start cell : Nat)
    (domain : Domain config) (sized : Sized context config field level precision stages source)
    (within : index ≤ config.stages) (positive : 0 < start) (range : start+count ≤ index+1)
    (hs : SEAEtaNewtonGeneration.SourcesBounded context config sums)
    (hc : SEAEtaNewtonGeneration.HistoryBounded context config previous index) :
    ((SEAEtaNewtonGeneration.source context route config sums previous index count start (fun _ => 0)).state cell).natAbs.size ≤
      totalCap field precision stages source :=
  (SEAEtaNewtonStageBounds.source_state_bits context route config sums previous index count start cell domain within positive range hs hc).trans
    (total_bound context config field level precision stages source index sized within)

end Cryptopals.CurveGeneratorNewtonBounds
