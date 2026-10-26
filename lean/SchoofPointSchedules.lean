import SchoofPointRegisters
import SchoofIntegerProjective

set_option autoImplicit false

/-! Literal source-order point arithmetic schedules. These share the
computed intermediates that the hosts share and retain computations before
later zero queries. Python's wrapper schedules are deliberately separate
from its subsequently repeated base-method addition. -/
namespace Cryptopals.SchoofPointSchedules

open SchoofIntBridge SchoofUnitCacheLookupWork SchoofPointRuntime SchoofPointRegisters

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

def doubleBody : List Instruction := [
  ⟨10,.mul 0 0⟩, ⟨11,.mul 1 1⟩, ⟨12,.mul 11 11⟩,
  ⟨13,.mul 0 11⟩, ⟨14,.scale 13 4⟩, ⟨15,.mul 2 2⟩,
  ⟨16,.scale 10 3⟩, ⟨17,.coefficient⟩, ⟨18,.mul 15 15⟩,
  ⟨19,.mul 17 18⟩, ⟨20,.add 16 19⟩,
  ⟨21,.mul 20 20⟩, ⟨22,.scale 14 2⟩, ⟨23,.sub 21 22⟩,
  ⟨24,.sub 14 23⟩, ⟨25,.mul 20 24⟩, ⟨26,.scale 12 8⟩,
  ⟨27,.sub 25 26⟩, ⟨28,.mul 1 2⟩, ⟨29,.scale 28 2⟩]

def csharpFront : List Instruction := [
  ⟨10,.mul 2 2⟩, ⟨11,.mul 5 5⟩, ⟨12,.mul 0 11⟩, ⟨13,.mul 3 10⟩,
  ⟨14,.mul 5 11⟩, ⟨15,.mul 1 14⟩, ⟨16,.mul 2 10⟩, ⟨17,.mul 4 16⟩,
  ⟨18,.sub 13 12⟩, ⟨19,.sub 17 15⟩]

def distinctTail : List Instruction := [
  ⟨20,.mul 18 18⟩, ⟨21,.mul 18 20⟩, ⟨22,.mul 12 20⟩,
  ⟨23,.mul 19 19⟩, ⟨24,.sub 23 21⟩, ⟨25,.scale 22 2⟩, ⟨26,.sub 24 25⟩,
  ⟨27,.sub 22 26⟩, ⟨28,.mul 19 27⟩, ⟨29,.mul 15 21⟩, ⟨30,.sub 28 29⟩,
  ⟨31,.mul 18 2⟩, ⟨32,.mul 31 5⟩]

def pythonH : List Instruction := [
  ⟨10,.mul 2 2⟩, ⟨11,.mul 5 5⟩, ⟨12,.mul 3 10⟩,
  ⟨13,.mul 0 11⟩, ⟨14,.sub 12 13⟩]

def pythonR : List Instruction := [
  ⟨15,.mul 2 10⟩, ⟨16,.mul 4 15⟩, ⟨17,.mul 5 11⟩,
  ⟨18,.mul 1 17⟩, ⟨19,.sub 16 18⟩]

def sameX : List Instruction := [
  ⟨10,.mul 2 2⟩, ⟨11,.mul 5 5⟩, ⟨12,.mul 0 11⟩,
  ⟨13,.mul 3 10⟩, ⟨14,.sub 12 13⟩]

def sameY : List Instruction := [
  ⟨15,.mul 5 11⟩, ⟨16,.mul 1 15⟩, ⟨17,.mul 2 10⟩,
  ⟨18,.mul 4 17⟩, ⟨19,.sub 16 18⟩]

def kind : Operation → Nat
  | .add _ _ => 0
  | .sub _ _ => 1
  | .mul _ _ => 2
  | .scale _ _ => 3
  | .coefficient => 4
  | .copy _ => 5

def counts (program : List Instruction) : List Nat :=
  (List.range 6).map (fun tag => (program.filter (fun instruction => kind instruction.operation=tag)).length)

theorem double_counts : counts doubleBody=[1,3,10,5,1,0] := by decide
theorem csharp_front_counts : counts csharpFront=[0,2,8,0,0,0] := by decide
theorem distinct_tail_counts : counts distinctTail=[0,4,8,1,0,0] := by decide
theorem python_h_counts : counts pythonH=[0,1,4,0,0,0] := by decide
theorem python_r_counts : counts pythonR=[0,1,4,0,0,0] := by decide
theorem same_x_counts : counts sameX=[0,1,4,0,0,0] := by decide
theorem same_y_counts : counts sameY=[0,1,4,0,0,0] := by decide

def pointAt (registers : Registers) (x y z : Nat) : Point :=
  ⟨registers x,registers y,registers z⟩

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def manualArithmetic (ctx : Context p height width) : SchoofIntegerProjective.Arithmetic Value where
  zero := ([],[])
  one := ([1],[])
  add := SchoofPairLinearWork.manualAdd p ctx.initial
  neg := fun value => (sourceIntegerNeg p value.1,sourceIntegerNeg p value.2)
  mul := SchoofPairProductWork.manual p ctx.initial ctx.cubic
  scale := fun value scalar => SchoofPairProductWork.manual p ctx.initial ctx.cubic value
    (SchoofPairScaleWork.constant p (scalar : Int))
  isZero := uncached ctx

theorem double_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    pointAt (reference ctx input doubleBody registers) 23 27 29=
      SchoofIntegerProjective.doubleFormula (manualArithmetic ctx)
        (SchoofCubicCacheWork.manual p ctx.initial input,[]) (pointAt registers 0 1 2) := by
  simp only [doubleBody,reference,instructionReference,operationReference,pointAt,
    Function.update_apply]
  rfl

theorem csharp_h_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input csharpFront registers 18=
      SchoofIntegerProjective.crossX (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5) := by
  simp only [csharpFront,reference,instructionReference,operationReference,
    Function.update_apply]
  rfl

theorem csharp_r_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input csharpFront registers 19=
      SchoofIntegerProjective.crossY (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5) := by
  simp only [csharpFront,reference,instructionReference,operationReference,
    Function.update_apply]
  rfl

theorem python_h_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input pythonH registers 14=
      SchoofIntegerProjective.crossX (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5) := by
  simp only [pythonH,reference,instructionReference,operationReference,
    Function.update_apply]
  rfl

theorem python_r_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input (pythonH++pythonR) registers 19=
      SchoofIntegerProjective.crossY (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5) := by
  simp only [pythonH,pythonR,List.cons_append,List.nil_append,reference,instructionReference,
    operationReference,Function.update_apply]
  rfl

theorem same_x_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input sameX registers 14=
      SchoofIntegerProjective.crossX (manualArithmetic ctx)
        (pointAt registers 3 4 5) (pointAt registers 0 1 2) := by
  simp only [sameX,reference,instructionReference,operationReference,Function.update_apply]
  rfl

theorem same_y_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    reference ctx input (sameX++sameY) registers 19=
      SchoofIntegerProjective.crossY (manualArithmetic ctx)
        (pointAt registers 3 4 5) (pointAt registers 0 1 2) := by
  simp only [sameX,sameY,List.cons_append,List.nil_append,reference,instructionReference,
    operationReference,Function.update_apply]
  rfl

theorem distinct_reference (ctx : Context p height width) (input : List Int) (registers : Registers) :
    pointAt (reference ctx input (csharpFront++distinctTail) registers) 26 30 32=
      SchoofIntegerProjective.addDistinctFormula (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5) := by
  simp only [csharpFront,distinctTail,List.cons_append,List.nil_append,reference,instructionReference,
    operationReference,pointAt,Function.update_apply]
  rfl

end Cryptopals.SchoofPointSchedules
