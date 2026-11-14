import CurveGeneratorPreparationPrices

set_option autoImplicit false
set_option Elab.async false

/-! Uniform all-outcome extraction prices. Saved pivots precede reduction;
raw residual subtraction, every control, rejected residual scans, growing
row references and the terminal guard are charged explicitly. -/
namespace Cryptopals.CurveGeneratorExtractionPrices

open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorPreparationPrices CurveGeneratorSeriesPrices

def heightCap (field input basis steps : Nat) : Nat := input+steps*(basis+1)+field
def controlUnit (precision weight : Nat) : Nat := (2*(precision+weight+1).size+1)^2
def arithmeticPrice (field residual basis : Nat) : Nat :=
  2*(2*(residual+basis+1)+1)^2+reductionPrice field (residual+basis+1)+3*(residual+basis+1)+9
def innerPrice (field precision weight residual basis : Nat) : Nat :=
  precision*(arithmeticPrice field residual basis+5*controlUnit precision weight+8)+2*controlUnit precision weight+1
def rowPrice (field precision weight input basis : Nat) : Nat :=
  let H := heightCap field input basis (weight+1)
  let U := controlUnit precision weight
  2*precision+(weight+1)+precision*input+U+8+
    (weight+1)*(innerPrice field precision weight H basis+3*U+9+H+3)+
    SEAEtaExtractionLoop.finalControls+SEAEtaResidualScan.budget precision H+1

theorem height_bound (context : Context) (field input basis steps I B K : Nat)
    (modulus : modulusBits context ≤ field) (hi : input ≤ I) (hb : basis ≤ B) (hk : steps ≤ K) :
    SEAEtaExtractionBounds.bits context input basis steps ≤ heightCap field I B K := by
  have product := Nat.mul_le_mul hk (Nat.add_le_add_right hb 1)
  cases mode : context.modulus with
  | none => simp only [SEAEtaExtractionBounds.bits,mode]; unfold heightCap; omega
  | some p =>
      have fieldBits : p.size ≤ field := by simpa only [modulusBits,mode,Option.map_some,Option.getD_some] using modulus
      simp only [SEAEtaExtractionBounds.bits,mode]
      unfold heightCap
      omega

theorem inner_control_bound (precision shift index P Y : Nat) (hp : precision ≤ P) (hs : shift ≤ precision) (hi : index ≤ precision) :
    SEAEtaExtractionWork.controls precision shift index ≤ 5*controlUnit P Y+8 := by
  have first := charge_bound index shift (P+Y+1) (by omega) (by omega)
  have second := charge_bound index 1 (P+Y+1) (by omega) (by omega)
  have third := charge_bound index (precision-shift) (P+Y+1) (by omega) (by omega)
  have fourth := charge_bound precision shift (P+Y+1) (by omega) (by omega)
  simp only [Nat.cast_one] at second
  unfold SEAEtaExtractionWork.controls controlUnit
  omega

theorem inner_final_bound (precision shift P Y : Nat) (hp : precision ≤ P) (hs : shift ≤ precision) :
    SEAEtaExtractionWork.finalControls precision shift ≤ 2*controlUnit P Y+1 := by
  have first := charge_bound precision shift (P+Y+1) (by omega) (by omega)
  have second := charge_bound (precision-shift) (precision-shift) (P+Y+1) (by omega) (by omega)
  unfold SEAEtaExtractionWork.finalControls controlUnit
  omega

theorem arithmetic_bound (context : Context) (field residual basis R B : Nat)
    (modulus : modulusBits context ≤ field) (hr : residual ≤ R) (hb : basis ≤ B) :
    SEAEtaExtractionWork.arithmeticBudget context residual basis ≤ arithmeticPrice field R B := by
  have width : SEAEtaExtractionWork.width residual basis ≤ R+B+1 := by unfold SEAEtaExtractionWork.width; omega
  have reduction := reduction_bound context field _ _ modulus width
  unfold SEAEtaExtractionWork.arithmeticBudget arithmeticPrice
  gcongr

theorem inner_bound (context : Context) (field precision shift residual basis P Y R B : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hs : shift ≤ precision)
    (hr : residual ≤ R) (hb : basis ≤ B) :
    SEAEtaExtractionWork.budget context precision shift residual basis ≤ innerPrice field P Y R B := by
  have arithmetic := arithmetic_bound context field residual basis R B modulus hr hb
  have products := Nat.mul_le_mul (show precision-shift ≤ P by omega) arithmetic
  have controls := sum_bound (fun k => SEAEtaExtractionWork.controls precision shift k) (precision-shift) P
    (5*controlUnit P Y+8) (by omega) (by intro k member; exact inner_control_bound precision shift k P Y hp hs (by omega))
  have final := inner_final_bound precision shift P Y hp hs
  unfold SEAEtaExtractionWork.budget innerPrice
  simp only [Nat.mul_add] at controls ⊢
  omega

theorem degree_control_bound (weight shift P Y : Nat) (hw : weight ≤ Y) (hs : shift ≤ weight) :
    SEAEtaExtractionLoop.controls weight shift ≤ 3*controlUnit P Y+9 := by
  have first := charge_bound (weight-shift) 0 (P+Y+1) (by omega) (by omega)
  have second := charge_bound weight (weight-shift) (P+Y+1) (by omega) (by omega)
  have third := charge_bound (weight-shift) 1 (P+Y+1) (by omega) (by omega)
  simp only [Nat.cast_zero] at first
  simp only [Nat.cast_one] at third
  unfold SEAEtaExtractionLoop.controls controlUnit
  rw [SEAEtaExtractionLoop.degree_cast weight shift hs]
  omega

theorem loop_bound (context : Context) (field precision weight input basis P Y I B : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hw : weight ≤ Y)
    (enough : weight < precision) (hi : input ≤ I) (hb : basis ≤ B) :
    SEAEtaExtractionBounds.budget context precision weight input basis (weight+1) ≤
      (Y+1)*(innerPrice field P Y (heightCap field I B (Y+1)) B+3*controlUnit P Y+9+heightCap field I B (Y+1)+3) := by
  apply sum_bound _ (weight+1) (Y+1) _ (by omega)
  intro k member
  have index : k ≤ weight := by omega
  have height := height_bound context field input basis k I B (Y+1) modulus hi hb (by omega)
  have inner := inner_bound context field precision k (SEAEtaExtractionBounds.bits context input basis k) basis
    P Y (heightCap field I B (Y+1)) B modulus hp (by omega) height hb
  have control := degree_control_bound weight k P Y hw index
  omega

theorem row_bound (context : Context) (field precision weight input basis P Y I B : Nat)
    (modulus : modulusBits context ≤ field) (hp : precision ≤ P) (hw : weight ≤ Y)
    (enough : weight < precision) (hi : input ≤ I) (hb : basis ≤ B) :
    SEAEtaExtractionRowWork.budget context precision weight input basis ≤ rowPrice field P Y I B := by
  have loop := loop_bound context field precision weight input basis P Y I B modulus hp hw enough hi hb
  have height := height_bound context field input basis (weight+1) I B (Y+1) modulus hi hb (by omega)
  have pivot := charge_bound weight 1 (P+Y+1) (by omega) (by omega)
  simp only [Nat.cast_one] at pivot
  have inputCopy := Nat.mul_le_mul hp hi
  have setup : SEAEtaExtractionRowWork.setupBudget precision weight input ≤
      2*P+(Y+1)+P*I+controlUnit P Y+8 := by
    unfold SEAEtaExtractionRowWork.setupBudget controlUnit
    omega
  have scan : SEAEtaResidualScan.budget precision (SEAEtaExtractionBounds.bits context input basis (weight+1)) ≤
      SEAEtaResidualScan.budget P (heightCap field I B (Y+1)) := by
    unfold SEAEtaResidualScan.budget SEAEtaResidualScan.cellBudget
    gcongr
  unfold SEAEtaExtractionRowWork.budget rowPrice
  dsimp only
  omega

def rowGuardPrice (count : Nat) : Nat := (2*(count+1).size+1)^2+count.size+5
def rowAdvancePrice (count : Nat) : Nat := (2*(count+1).size+1)^2+(count+1)+3
def rowsPrice (field precision weight input basis count : Nat) : Nat :=
  count*(rowGuardPrice count+rowPrice field precision weight input basis+rowAdvancePrice count+1)+rowGuardPrice count+4

theorem guard_bound (index total count : Nat) (hi : index ≤ count) (ht : total ≤ count) :
    SEAEtaExtractionRows.guardCost index total ≤ rowGuardPrice count := by
  have charge := charge_bound index total (count+1) (by omega) (by omega)
  have bits := Nat.size_le_size hi
  unfold SEAEtaExtractionRows.guardCost rowGuardPrice
  omega

theorem advance_bound (index count : Nat) (within : index ≤ count) :
    SEAEtaExtractionRows.advanceCost index ≤ rowAdvancePrice count := by
  have charge := charge_bound index 1 (count+1) (by omega) (by omega)
  simp only [Nat.cast_one] at charge
  unfold SEAEtaExtractionRows.advanceCost rowAdvancePrice
  omega

theorem rows_run_bound (context : Context) (field precision input basis P Y I B count total index : Nat)
    (inputs : List SEAEtaExtractionRows.Input) (modulus : modulusBits context ≤ field) (hp : precision ≤ P)
    (hi : input ≤ I) (hb : basis ≤ B) (ht : total ≤ count) (slots : index+inputs.length ≤ total)
    (weights : ∀ item ∈ inputs, item.weight ≤ Y ∧ item.weight < precision) :
    SEAEtaExtractionRows.budget context precision total input basis inputs index ≤
      inputs.length*(rowGuardPrice count+rowPrice field P Y I B+rowAdvancePrice count+1)+rowGuardPrice count+1 := by
  induction inputs generalizing index with
  | nil =>
      have guard := guard_bound index total count (by simp only [List.length_nil,Nat.add_zero] at slots; omega) ht
      simp only [SEAEtaExtractionRows.budget,List.length_nil,Nat.zero_mul,Nat.zero_add]
      omega
  | cons item rest ih =>
      have weight := weights item List.mem_cons_self
      have row := row_bound context field precision item.weight input basis P Y I B modulus hp weight.1 weight.2 hi hb
      have indexBound : index ≤ count := by simp only [List.length_cons] at slots; omega
      have guard := guard_bound index total count indexBound ht
      have advance := advance_bound index count indexBound
      have later := ih (index+1) (by simp only [List.length_cons] at slots; omega)
        (fun other member => weights other (List.mem_cons_of_mem item member))
      simp only [SEAEtaExtractionRows.budget,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem rows_bound (context : Context) (field precision input basis P Y I B count : Nat)
    (inputs : List SEAEtaExtractionRows.Input) (modulus : modulusBits context ≤ field) (hp : precision ≤ P)
    (hi : input ≤ I) (hb : basis ≤ B) (within : inputs.length ≤ count)
    (weights : ∀ item ∈ inputs, item.weight ≤ Y ∧ item.weight < precision) :
    SEAEtaExtractionRows.entryBudget context precision input basis inputs ≤ rowsPrice field P Y I B count := by
  have run := rows_run_bound context field precision input basis P Y I B count inputs.length 0 inputs modulus hp hi hb within (by omega) weights
  have count := Nat.mul_le_mul_right (rowGuardPrice count+rowPrice field P Y I B+rowAdvancePrice count+1) within
  unfold SEAEtaExtractionRows.entryBudget rowsPrice
  omega

end Cryptopals.CurveGeneratorExtractionPrices
