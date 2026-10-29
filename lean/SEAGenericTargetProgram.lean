import SEAProgramSemantics
import SEAElkiesProposalProgram59

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 2000000

/-! Literal shared-register arithmetic for the generic eta target. Registers
0,1,2 are the source a,b,g. Each following instruction is one actual outer
arithmetic call in source evaluation order; partial bodies have their own
previously proved prices. No intermediate is recomputed by this model. -/
namespace Cryptopals.SEAGenericTargetProgram

open SEAProgramWork

def code (ell s : Nat) : List Instruction := [
  .unary .neg 0, -- register 3
  .constant (3), -- register 4
  .binary .div 3 4, -- register 5
  .unary .neg 1, -- register 6
  .constant (2), -- register 7
  .binary .div 6 7, -- register 8
  .unary (.power 3) 5, -- register 9
  .unary (.power 2) 8, -- register 10
  .binary .sub 9 10, -- register 11
  .constant (1728), -- register 12
  .binary .div 11 12, -- register 13
  .unary (.power 3) 5, -- register 14
  .binary .div 14 13, -- register 15
  .binary (.partialDerivative 1 0) 2 15, -- register 16
  .binary (.partialDerivative 0 1) 2 15, -- register 17
  .binary (.partialDerivative 1 1) 2 15, -- register 18
  .binary .mul 2 16, -- register 19
  .binary .mul 15 17, -- register 20
  .unary (.power (12/s)) 2, -- register 21
  .binary .mul 13 21, -- register 22
  .constant (ell), -- register 23
  .unary (.power 12) 23, -- register 24
  .binary .div 22 24, -- register 25
  .constant (12), -- register 26
  .unary .neg 26, -- register 27
  .binary .mul 27 8, -- register 28
  .binary .mul 28 20, -- register 29
  .constant (s), -- register 30
  .binary .mul 30 5, -- register 31
  .binary .mul 31 19, -- register 32
  .binary .div 29 32, -- register 33
  .constant (s), -- register 34
  .unary .neg 34, -- register 35
  .constant (12), -- register 36
  .binary .div 35 36, -- register 37
  .binary .mul 37 33, -- register 38
  .binary .mul 38 2, -- register 39
  .unary .neg 5, -- register 40
  .binary .mul 40 5, -- register 41
  .binary .mul 41 8, -- register 42
  .binary .div 42 13, -- register 43
  .binary .mul 5 33, -- register 44
  .binary .div 8 44, -- register 45
  .binary .mul 39 16, -- register 46
  .binary (.partialDerivative 2 0) 2 15, -- register 47
  .binary .mul 39 47, -- register 48
  .binary .mul 43 18, -- register 49
  .binary .add 48 49, -- register 50
  .binary .mul 2 50, -- register 51
  .binary .add 46 51, -- register 52
  .binary .mul 43 17, -- register 53
  .binary (.partialDerivative 0 2) 2 15, -- register 54
  .binary .mul 43 54, -- register 55
  .binary .mul 39 18, -- register 56
  .binary .add 55 56, -- register 57
  .binary .mul 15 57, -- register 58
  .binary .add 53 58, -- register 59
  .constant (s), -- register 60
  .unary .neg 60, -- register 61
  .binary .mul 61 52, -- register 62
  .constant (12), -- register 63
  .binary .div 62 63, -- register 64
  .binary .mul 45 59, -- register 65
  .binary .sub 64 65, -- register 66
  .binary .div 66 20, -- register 67
  .constant (12), -- register 68
  .binary .mul 68 67, -- register 69
  .binary .div 69 45, -- register 70
  .constant (6), -- register 71
  .binary .mul 71 5, -- register 72
  .binary .mul 72 5, -- register 73
  .binary .div 73 8, -- register 74
  .binary .add 70 74, -- register 75
  .constant (4), -- register 76
  .binary .mul 76 8, -- register 77
  .binary .div 77 5, -- register 78
  .binary .sub 75 78, -- register 79
  .binary .mul 33 79, -- register 80
  .binary .sub 5 80, -- register 81
  .binary .mul 33 33, -- register 82
  .binary .add 81 82, -- register 83
  .constant (ell), -- register 84
  .constant (ell), -- register 85
  .binary .mul 84 85, -- register 86
  .binary .div 83 86, -- register 87
  .unary (.power 3) 87, -- register 88
  .binary .div 88 25, -- register 89
  .constant (ell), -- register 90
  .unary (.power s) 90, -- register 91
  .binary .div 91 2, -- register 92
  .constant (s), -- register 93
  .binary .mul 93 33, -- register 94
  .binary .mul 94 92, -- register 95
  .constant (12), -- register 96
  .binary .div 95 96, -- register 97
  .unary .neg 97, -- register 98
  .binary (.partialDerivative 1 0) 92 89, -- register 99
  .binary .mul 98 99, -- register 100
  .constant (ell), -- register 101
  .binary (.partialDerivative 0 1) 92 89, -- register 102
  .binary .mul 101 102, -- register 103
  .binary .div 100 103, -- register 104
  .unary .neg 87, -- register 105
  .binary .mul 105 104, -- register 106
  .binary .div 106 89, -- register 107
  .constant (3), -- register 108
  .unary .neg 108, -- register 109
  .constant (ell), -- register 110
  .unary (.power 4) 110, -- register 111
  .binary .mul 109 111, -- register 112
  .binary .mul 112 87, -- register 113
  .constant (2), -- register 114
  .unary .neg 114, -- register 115
  .constant (ell), -- register 116
  .unary (.power 6) 116, -- register 117
  .binary .mul 115 117, -- register 118
  .binary .mul 118 107, -- register 119
  .constant (ell), -- register 120
  .unary .neg 120, -- register 121
  .binary .mul 121 33, -- register 122
  .constant (2), -- register 123
  .binary .div 122 123, -- register 124
]

def outputs : List Nat := [113, 119, 124]

def initial {T : Type} (a b g : T) : Environment T := fun n => if n=0 then a else if n=1 then b else g

def pureArithmetic {T : Type} (ops : SEAElkiesProposalProgram59.Arithmetic T) : SEAProgramSemantics.Arithmetic T where
  constant := fun n => if n<0 then ops.neg (ops.natural n.natAbs) else ops.natural n.natAbs
  unary := fun operation value => match operation with
    | .neg => ops.neg value
    | .power n => ops.power value n
    | .inverse | .guard => value
  binary := fun operation left right => match operation with
    | .add => ops.add left right
    | .sub => ops.sub left right
    | .mul => ops.mul left right
    | .div => ops.div left right
    | .partialDerivative dx dy => ops.modularPartial left right dx dy

theorem instruction_count (ell s : Nat) : (code ell s).length=122 := rfl

theorem outputs_in_scope (ell s : Nat) : ∀ index∈outputs,index < 3+(code ell s).length := by
  intro index member
  simp [outputs] at member
  rw [instruction_count]
  omega

theorem well_scoped (ell s : Nat) : Scoped 3 (code ell s) := by
  simp [code,Scoped,references]

theorem pure_outputs {T : Type} (ops : SEAElkiesProposalProgram59.Arithmetic T) (ell s : Nat) (a b g : T) :
    outputs.map (SEAProgramSemantics.evaluate (pureArithmetic ops) (code ell s) 3 (initial a b g))=
      let target := SEAElkiesProposalProgram59.genericProposal ops ell s a b g
      [target.a,target.b,target.coordinateSum] := by rfl

def compute {T S : Type} (ops : Arithmetic T S) (ell s : Nat) (a b g : T) : SEAStateResult.Action (List T) S :=
  finish ops (code ell s) 3 (initial a b g) outputs

def budget (prices : Prices) (ell s : Nat) : Nat := SEAProgramWork.budget prices (code ell s)+1

theorem complete_bounded {T S : Type} (ops : Arithmetic T S) (prices : Prices) (safe : Safe ops prices)
    (ell s : Nat) (a b g : T) :
    SEAStateResult.Bounded (fun _ => True) (fun _ => True) (budget prices ell s) (compute ops ell s a b g) :=
  finish_bounded ops prices safe _ _ _ _

theorem returned_arity {T S : Type} (ops : Arithmetic T S) (ell s : Nat) (a b g : T) (state : S) (answer : List T)
    (returned : (compute ops ell s a b g state).value=some answer) : answer.length=3 :=
  returned_output_length ops _ _ _ _ state answer returned

theorem returned_formula {T S D : Type} (ops : Arithmetic T S)
    (pureOps : SEAElkiesProposalProgram59.Arithmetic D) (decode : T → D)
    (meaning : SEAProgramSemantics.Meaning ops (pureArithmetic pureOps) decode)
    (ell s : Nat) (a b g : T) (state : S) (answer : List T)
    (returned : (compute ops ell s a b g state).value=some answer) :
    answer.map decode=let target := SEAElkiesProposalProgram59.genericProposal pureOps ell s (decode a) (decode b) (decode g)
      [target.a,target.b,target.coordinateSum] := by
  have result := SEAProgramSemantics.finish_decodes ops (pureArithmetic pureOps) decode meaning
    (code ell s) 3 (initial a b g) outputs state answer returned
  have mapped : (fun i => decode (initial a b g i))=initial (decode a) (decode b) (decode g) := by
    funext i
    simp only [initial]
    split <;> (try split) <;> rfl
  rw [mapped,pure_outputs] at result
  exact result

end Cryptopals.SEAGenericTargetProgram
