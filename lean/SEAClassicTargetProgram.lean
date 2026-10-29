import SEAClassicRawSyntax

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1800000

/-! Both actual classic source expression schedules, before and after
the dj branch and the exceptional square root. Raw integer powers and
products remain separate from modular powers and explicit normalization.
The two sixth-power calls occur before any sign sorting/deduplication. -/
namespace Cryptopals.SEAClassicTargetProgram

open SEAHeightProgram SEAClassicRawSyntax

def references (i : Instruction Operation) : List Nat :=
  match i.operation with
  | .constant _ => []
  | .add | .sub | .mul | .partialDerivative _ _ => [i.left,i.right]
  | _ => [i.left]

def Scoped : Nat → List (Instruction Operation) → Prop
  | _,[] => True
  | next,i::rest => (∀ register∈references i, register<next) ∧ Scoped (next+1) rest

def pythonPrepareCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.neg,0,0⟩, -- register 3
  ⟨.constant (3),0,0⟩, -- register 4
  ⟨.inverse,4,0⟩, -- register 5
  ⟨.mul,3,5⟩, -- register 6
  ⟨.normalize,6,0⟩, -- register 7
  ⟨.neg,1,0⟩, -- register 8
  ⟨.constant (2),0,0⟩, -- register 9
  ⟨.inverse,9,0⟩, -- register 10
  ⟨.mul,8,10⟩, -- register 11
  ⟨.normalize,11,0⟩, -- register 12
  ⟨.integerPower (3),7,0⟩, -- register 13
  ⟨.integerPower (2),12,0⟩, -- register 14
  ⟨.sub,13,14⟩, -- register 15
  ⟨.constant (1728),0,0⟩, -- register 16
  ⟨.inverse,16,0⟩, -- register 17
  ⟨.mul,15,17⟩, -- register 18
  ⟨.normalize,18,0⟩, -- register 19
  ⟨.integerPower (3),7,0⟩, -- register 20
  ⟨.inverse,19,0⟩, -- register 21
  ⟨.mul,20,21⟩, -- register 22
  ⟨.normalize,22,0⟩, -- register 23
  ⟨.partialDerivative (1) (0),2,23⟩, -- register 24
  ⟨.partialDerivative (0) (1),2,23⟩, -- register 25
  ⟨.partialDerivative (1) (1),2,23⟩, -- register 26
  ⟨.mul,2,24⟩, -- register 27
  ⟨.normalize,27,0⟩, -- register 28
  ⟨.mul,23,25⟩, -- register 29
  ⟨.normalize,29,0⟩, -- register 30
  ⟨.quotientPower (s),2,0⟩, -- register 31
  ⟨.mul,19,31⟩, -- register 32
  ⟨.constant ((ell : Int)),0,0⟩, -- register 33
  ⟨.modularPower (12),33,0⟩, -- register 34
  ⟨.inverse,34,0⟩, -- register 35
  ⟨.mul,32,35⟩, -- register 36
  ⟨.normalize,36,0⟩, -- register 37
  ⟨.neg,7,0⟩, -- register 38
  ⟨.mul,38,7⟩, -- register 39
  ⟨.mul,39,12⟩, -- register 40
  ⟨.inverse,19,0⟩, -- register 41
  ⟨.mul,40,41⟩, -- register 42
  ⟨.normalize,42,0⟩, -- register 43
]

def pythonPrepareStart : Nat := 3
def pythonPrepareOutputs : List Nat := [0, 1, 2, 7, 12, 19, 23, 24, 25, 26, 28, 30, 37, 43]

def pythonExceptionalCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.constant (12),0,0⟩, -- register 44
  ⟨.partialDerivative (0) (2),2,23⟩, -- register 45
  ⟨.mul,44,45⟩, -- register 46
  ⟨.integerPower (2),43,0⟩, -- register 47
  ⟨.mul,46,47⟩, -- register 48
  ⟨.constant ((s : Int)),0,0⟩, -- register 49
  ⟨.mul,49,28⟩, -- register 50
  ⟨.inverse,50,0⟩, -- register 51
  ⟨.mul,48,51⟩, -- register 52
  ⟨.normalize,52,0⟩, -- register 53
  ⟨.constant (12),0,0⟩, -- register 54
  ⟨.mul,54,53⟩, -- register 55
  ⟨.add,7,55⟩, -- register 56
  ⟨.constant ((ell : Int)),0,0⟩, -- register 57
  ⟨.constant ((ell : Int)),0,0⟩, -- register 58
  ⟨.mul,57,58⟩, -- register 59
  ⟨.inverse,59,0⟩, -- register 60
  ⟨.mul,56,60⟩, -- register 61
  ⟨.normalize,61,0⟩, -- register 62
  ⟨.integerPower (3),62,0⟩, -- register 63
  ⟨.inverse,37,0⟩, -- register 64
  ⟨.mul,63,64⟩, -- register 65
  ⟨.normalize,65,0⟩, -- register 66
  ⟨.constant (1728),0,0⟩, -- register 67
  ⟨.sub,66,67⟩, -- register 68
  ⟨.mul,68,37⟩, -- register 69
]

def pythonExceptionalStart : Nat := 44
def pythonExceptionalOutputs : List Nat := [69]

def pythonSignsCode (ell _s : Nat) : List (Instruction Operation) := [
  ⟨.constant ((-3)),0,0⟩, -- register 71
  ⟨.constant ((ell : Int)),0,0⟩, -- register 72
  ⟨.modularPower (4),72,0⟩, -- register 73
  ⟨.mul,71,73⟩, -- register 74
  ⟨.mul,74,62⟩, -- register 75
  ⟨.normalize,75,0⟩, -- register 76
  ⟨.constant (2),0,0⟩, -- register 77
  ⟨.constant ((ell : Int)),0,0⟩, -- register 78
  ⟨.modularPower (6),78,0⟩, -- register 79
  ⟨.mul,77,79⟩, -- register 80
  ⟨.mul,80,70⟩, -- register 81
  ⟨.normalize,81,0⟩, -- register 82
  ⟨.constant ((-2)),0,0⟩, -- register 83
  ⟨.constant ((ell : Int)),0,0⟩, -- register 84
  ⟨.modularPower (6),84,0⟩, -- register 85
  ⟨.mul,83,85⟩, -- register 86
  ⟨.mul,86,70⟩, -- register 87
  ⟨.normalize,87,0⟩, -- register 88
]

def pythonSignsStart : Nat := 71
def pythonSignsOutputs : List Nat := [76, 82, 88, 70]

def pythonRegularCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.constant ((-12)),0,0⟩, -- register 44
  ⟨.mul,44,12⟩, -- register 45
  ⟨.mul,45,30⟩, -- register 46
  ⟨.constant ((s : Int)),0,0⟩, -- register 47
  ⟨.mul,47,7⟩, -- register 48
  ⟨.mul,48,28⟩, -- register 49
  ⟨.inverse,49,0⟩, -- register 50
  ⟨.mul,46,50⟩, -- register 51
  ⟨.normalize,51,0⟩, -- register 52
  ⟨.constant ((-(s : Int))),0,0⟩, -- register 53
  ⟨.constant (12),0,0⟩, -- register 54
  ⟨.inverse,54,0⟩, -- register 55
  ⟨.mul,53,55⟩, -- register 56
  ⟨.mul,56,52⟩, -- register 57
  ⟨.mul,57,2⟩, -- register 58
  ⟨.normalize,58,0⟩, -- register 59
  ⟨.mul,7,52⟩, -- register 60
  ⟨.inverse,60,0⟩, -- register 61
  ⟨.mul,12,61⟩, -- register 62
  ⟨.normalize,62,0⟩, -- register 63
  ⟨.mul,59,24⟩, -- register 64
  ⟨.partialDerivative (2) (0),2,23⟩, -- register 65
  ⟨.mul,59,65⟩, -- register 66
  ⟨.mul,43,26⟩, -- register 67
  ⟨.add,66,67⟩, -- register 68
  ⟨.mul,2,68⟩, -- register 69
  ⟨.add,64,69⟩, -- register 70
  ⟨.normalize,70,0⟩, -- register 71
  ⟨.mul,43,25⟩, -- register 72
  ⟨.partialDerivative (0) (2),2,23⟩, -- register 73
  ⟨.mul,43,73⟩, -- register 74
  ⟨.mul,59,26⟩, -- register 75
  ⟨.add,74,75⟩, -- register 76
  ⟨.mul,23,76⟩, -- register 77
  ⟨.add,72,77⟩, -- register 78
  ⟨.normalize,78,0⟩, -- register 79
  ⟨.constant ((-(s : Int))),0,0⟩, -- register 80
  ⟨.mul,80,71⟩, -- register 81
  ⟨.constant (12),0,0⟩, -- register 82
  ⟨.inverse,82,0⟩, -- register 83
  ⟨.mul,81,83⟩, -- register 84
  ⟨.mul,63,79⟩, -- register 85
  ⟨.sub,84,85⟩, -- register 86
  ⟨.inverse,30,0⟩, -- register 87
  ⟨.mul,86,87⟩, -- register 88
  ⟨.normalize,88,0⟩, -- register 89
  ⟨.constant (12),0,0⟩, -- register 90
  ⟨.mul,90,89⟩, -- register 91
  ⟨.inverse,63,0⟩, -- register 92
  ⟨.mul,91,92⟩, -- register 93
  ⟨.constant (6),0,0⟩, -- register 94
  ⟨.mul,94,7⟩, -- register 95
  ⟨.mul,95,7⟩, -- register 96
  ⟨.inverse,12,0⟩, -- register 97
  ⟨.mul,96,97⟩, -- register 98
  ⟨.add,93,98⟩, -- register 99
  ⟨.constant (4),0,0⟩, -- register 100
  ⟨.mul,100,12⟩, -- register 101
  ⟨.inverse,7,0⟩, -- register 102
  ⟨.mul,101,102⟩, -- register 103
  ⟨.sub,99,103⟩, -- register 104
  ⟨.mul,52,104⟩, -- register 105
  ⟨.sub,7,105⟩, -- register 106
  ⟨.mul,52,52⟩, -- register 107
  ⟨.add,106,107⟩, -- register 108
  ⟨.constant ((ell : Int)),0,0⟩, -- register 109
  ⟨.constant ((ell : Int)),0,0⟩, -- register 110
  ⟨.mul,109,110⟩, -- register 111
  ⟨.inverse,111,0⟩, -- register 112
  ⟨.mul,108,112⟩, -- register 113
  ⟨.normalize,113,0⟩, -- register 114
  ⟨.integerPower (3),114,0⟩, -- register 115
  ⟨.inverse,37,0⟩, -- register 116
  ⟨.mul,115,116⟩, -- register 117
  ⟨.normalize,117,0⟩, -- register 118
  ⟨.constant ((ell : Int)),0,0⟩, -- register 119
  ⟨.modularPower (s),119,0⟩, -- register 120
  ⟨.inverse,2,0⟩, -- register 121
  ⟨.mul,120,121⟩, -- register 122
  ⟨.normalize,122,0⟩, -- register 123
  ⟨.constant ((s : Int)),0,0⟩, -- register 124
  ⟨.mul,124,52⟩, -- register 125
  ⟨.mul,125,123⟩, -- register 126
  ⟨.constant (12),0,0⟩, -- register 127
  ⟨.inverse,127,0⟩, -- register 128
  ⟨.mul,126,128⟩, -- register 129
  ⟨.normalize,129,0⟩, -- register 130
  ⟨.neg,130,0⟩, -- register 131
  ⟨.partialDerivative (1) (0),123,118⟩, -- register 132
  ⟨.mul,131,132⟩, -- register 133
  ⟨.constant ((ell : Int)),0,0⟩, -- register 134
  ⟨.partialDerivative (0) (1),123,118⟩, -- register 135
  ⟨.mul,134,135⟩, -- register 136
  ⟨.inverse,136,0⟩, -- register 137
  ⟨.mul,133,137⟩, -- register 138
  ⟨.normalize,138,0⟩, -- register 139
  ⟨.neg,114,0⟩, -- register 140
  ⟨.mul,140,139⟩, -- register 141
  ⟨.inverse,118,0⟩, -- register 142
  ⟨.mul,141,142⟩, -- register 143
  ⟨.normalize,143,0⟩, -- register 144
  ⟨.constant ((-3)),0,0⟩, -- register 145
  ⟨.constant ((ell : Int)),0,0⟩, -- register 146
  ⟨.modularPower (4),146,0⟩, -- register 147
  ⟨.mul,145,147⟩, -- register 148
  ⟨.mul,148,114⟩, -- register 149
  ⟨.normalize,149,0⟩, -- register 150
  ⟨.constant ((-2)),0,0⟩, -- register 151
  ⟨.constant ((ell : Int)),0,0⟩, -- register 152
  ⟨.modularPower (6),152,0⟩, -- register 153
  ⟨.mul,151,153⟩, -- register 154
  ⟨.mul,154,144⟩, -- register 155
  ⟨.normalize,155,0⟩, -- register 156
  ⟨.constant ((-(ell : Int))),0,0⟩, -- register 157
  ⟨.mul,157,52⟩, -- register 158
  ⟨.constant (2),0,0⟩, -- register 159
  ⟨.inverse,159,0⟩, -- register 160
  ⟨.mul,158,160⟩, -- register 161
  ⟨.normalize,161,0⟩, -- register 162
]

def pythonRegularStart : Nat := 44
def pythonRegularOutputs : List Nat := [150, 156, 162]

def csharpPrepareCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.neg,0,0⟩, -- register 3
  ⟨.constant (3),0,0⟩, -- register 4
  ⟨.inverse,4,0⟩, -- register 5
  ⟨.mul,3,5⟩, -- register 6
  ⟨.normalize,6,0⟩, -- register 7
  ⟨.neg,1,0⟩, -- register 8
  ⟨.constant (2),0,0⟩, -- register 9
  ⟨.inverse,9,0⟩, -- register 10
  ⟨.mul,8,10⟩, -- register 11
  ⟨.normalize,11,0⟩, -- register 12
  ⟨.mul,7,7⟩, -- register 13
  ⟨.mul,13,7⟩, -- register 14
  ⟨.mul,12,12⟩, -- register 15
  ⟨.sub,14,15⟩, -- register 16
  ⟨.constant (1728),0,0⟩, -- register 17
  ⟨.inverse,17,0⟩, -- register 18
  ⟨.mul,16,18⟩, -- register 19
  ⟨.normalize,19,0⟩, -- register 20
  ⟨.mul,7,7⟩, -- register 21
  ⟨.mul,21,7⟩, -- register 22
  ⟨.inverse,20,0⟩, -- register 23
  ⟨.mul,22,23⟩, -- register 24
  ⟨.normalize,24,0⟩, -- register 25
  ⟨.partialDerivative (1) (0),2,25⟩, -- register 26
  ⟨.partialDerivative (0) (1),2,25⟩, -- register 27
  ⟨.partialDerivative (1) (1),2,25⟩, -- register 28
  ⟨.mul,2,26⟩, -- register 29
  ⟨.normalize,29,0⟩, -- register 30
  ⟨.mul,25,27⟩, -- register 31
  ⟨.normalize,31,0⟩, -- register 32
  ⟨.quotientPower (s),2,0⟩, -- register 33
  ⟨.mul,20,33⟩, -- register 34
  ⟨.constant ((ell : Int)),0,0⟩, -- register 35
  ⟨.modularPower (12),35,0⟩, -- register 36
  ⟨.inverse,36,0⟩, -- register 37
  ⟨.mul,34,37⟩, -- register 38
  ⟨.normalize,38,0⟩, -- register 39
  ⟨.neg,7,0⟩, -- register 40
  ⟨.mul,40,7⟩, -- register 41
  ⟨.mul,41,12⟩, -- register 42
  ⟨.inverse,20,0⟩, -- register 43
  ⟨.mul,42,43⟩, -- register 44
  ⟨.normalize,44,0⟩, -- register 45
]

def csharpPrepareStart : Nat := 3
def csharpPrepareOutputs : List Nat := [0, 1, 2, 7, 12, 20, 25, 26, 27, 28, 30, 32, 39, 45]

def csharpExceptionalCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.constant (12),0,0⟩, -- register 46
  ⟨.partialDerivative (0) (2),2,25⟩, -- register 47
  ⟨.mul,46,47⟩, -- register 48
  ⟨.mul,48,45⟩, -- register 49
  ⟨.mul,49,45⟩, -- register 50
  ⟨.constant ((s : Int)),0,0⟩, -- register 51
  ⟨.mul,51,30⟩, -- register 52
  ⟨.inverse,52,0⟩, -- register 53
  ⟨.mul,50,53⟩, -- register 54
  ⟨.normalize,54,0⟩, -- register 55
  ⟨.constant (12),0,0⟩, -- register 56
  ⟨.mul,56,55⟩, -- register 57
  ⟨.add,7,57⟩, -- register 58
  ⟨.constant ((ell : Int)),0,0⟩, -- register 59
  ⟨.constant ((ell : Int)),0,0⟩, -- register 60
  ⟨.mul,59,60⟩, -- register 61
  ⟨.inverse,61,0⟩, -- register 62
  ⟨.mul,58,62⟩, -- register 63
  ⟨.normalize,63,0⟩, -- register 64
  ⟨.mul,64,64⟩, -- register 65
  ⟨.mul,65,64⟩, -- register 66
  ⟨.inverse,39,0⟩, -- register 67
  ⟨.mul,66,67⟩, -- register 68
  ⟨.normalize,68,0⟩, -- register 69
  ⟨.constant (1728),0,0⟩, -- register 70
  ⟨.sub,69,70⟩, -- register 71
  ⟨.mul,71,39⟩, -- register 72
]

def csharpExceptionalStart : Nat := 46
def csharpExceptionalOutputs : List Nat := [72]

def csharpSignsCode (ell _s : Nat) : List (Instruction Operation) := [
  ⟨.constant ((-3)),0,0⟩, -- register 74
  ⟨.constant ((ell : Int)),0,0⟩, -- register 75
  ⟨.modularPower (4),75,0⟩, -- register 76
  ⟨.mul,74,76⟩, -- register 77
  ⟨.mul,77,64⟩, -- register 78
  ⟨.normalize,78,0⟩, -- register 79
  ⟨.constant (2),0,0⟩, -- register 80
  ⟨.constant ((ell : Int)),0,0⟩, -- register 81
  ⟨.modularPower (6),81,0⟩, -- register 82
  ⟨.mul,80,82⟩, -- register 83
  ⟨.mul,83,73⟩, -- register 84
  ⟨.normalize,84,0⟩, -- register 85
  ⟨.constant ((-2)),0,0⟩, -- register 86
  ⟨.constant ((ell : Int)),0,0⟩, -- register 87
  ⟨.modularPower (6),87,0⟩, -- register 88
  ⟨.mul,86,88⟩, -- register 89
  ⟨.mul,89,73⟩, -- register 90
  ⟨.normalize,90,0⟩, -- register 91
]

def csharpSignsStart : Nat := 74
def csharpSignsOutputs : List Nat := [79, 85, 91, 73]

def csharpRegularCode (ell s : Nat) : List (Instruction Operation) := [
  ⟨.constant ((-12)),0,0⟩, -- register 46
  ⟨.mul,46,12⟩, -- register 47
  ⟨.mul,47,32⟩, -- register 48
  ⟨.constant ((s : Int)),0,0⟩, -- register 49
  ⟨.mul,49,7⟩, -- register 50
  ⟨.mul,50,30⟩, -- register 51
  ⟨.inverse,51,0⟩, -- register 52
  ⟨.mul,48,52⟩, -- register 53
  ⟨.normalize,53,0⟩, -- register 54
  ⟨.constant ((-(s : Int))),0,0⟩, -- register 55
  ⟨.constant (12),0,0⟩, -- register 56
  ⟨.inverse,56,0⟩, -- register 57
  ⟨.mul,55,57⟩, -- register 58
  ⟨.mul,58,54⟩, -- register 59
  ⟨.mul,59,2⟩, -- register 60
  ⟨.normalize,60,0⟩, -- register 61
  ⟨.mul,7,54⟩, -- register 62
  ⟨.inverse,62,0⟩, -- register 63
  ⟨.mul,12,63⟩, -- register 64
  ⟨.normalize,64,0⟩, -- register 65
  ⟨.mul,61,26⟩, -- register 66
  ⟨.partialDerivative (2) (0),2,25⟩, -- register 67
  ⟨.mul,61,67⟩, -- register 68
  ⟨.mul,45,28⟩, -- register 69
  ⟨.add,68,69⟩, -- register 70
  ⟨.mul,2,70⟩, -- register 71
  ⟨.add,66,71⟩, -- register 72
  ⟨.normalize,72,0⟩, -- register 73
  ⟨.mul,45,27⟩, -- register 74
  ⟨.partialDerivative (0) (2),2,25⟩, -- register 75
  ⟨.mul,45,75⟩, -- register 76
  ⟨.mul,61,28⟩, -- register 77
  ⟨.add,76,77⟩, -- register 78
  ⟨.mul,25,78⟩, -- register 79
  ⟨.add,74,79⟩, -- register 80
  ⟨.normalize,80,0⟩, -- register 81
  ⟨.constant ((-(s : Int))),0,0⟩, -- register 82
  ⟨.mul,82,73⟩, -- register 83
  ⟨.constant (12),0,0⟩, -- register 84
  ⟨.inverse,84,0⟩, -- register 85
  ⟨.mul,83,85⟩, -- register 86
  ⟨.mul,65,81⟩, -- register 87
  ⟨.sub,86,87⟩, -- register 88
  ⟨.inverse,32,0⟩, -- register 89
  ⟨.mul,88,89⟩, -- register 90
  ⟨.normalize,90,0⟩, -- register 91
  ⟨.constant (12),0,0⟩, -- register 92
  ⟨.mul,92,91⟩, -- register 93
  ⟨.inverse,65,0⟩, -- register 94
  ⟨.mul,93,94⟩, -- register 95
  ⟨.constant (6),0,0⟩, -- register 96
  ⟨.mul,96,7⟩, -- register 97
  ⟨.mul,97,7⟩, -- register 98
  ⟨.inverse,12,0⟩, -- register 99
  ⟨.mul,98,99⟩, -- register 100
  ⟨.add,95,100⟩, -- register 101
  ⟨.constant (4),0,0⟩, -- register 102
  ⟨.mul,102,12⟩, -- register 103
  ⟨.inverse,7,0⟩, -- register 104
  ⟨.mul,103,104⟩, -- register 105
  ⟨.sub,101,105⟩, -- register 106
  ⟨.mul,54,106⟩, -- register 107
  ⟨.sub,7,107⟩, -- register 108
  ⟨.mul,54,54⟩, -- register 109
  ⟨.add,108,109⟩, -- register 110
  ⟨.constant ((ell : Int)),0,0⟩, -- register 111
  ⟨.constant ((ell : Int)),0,0⟩, -- register 112
  ⟨.mul,111,112⟩, -- register 113
  ⟨.inverse,113,0⟩, -- register 114
  ⟨.mul,110,114⟩, -- register 115
  ⟨.normalize,115,0⟩, -- register 116
  ⟨.mul,116,116⟩, -- register 117
  ⟨.mul,117,116⟩, -- register 118
  ⟨.inverse,39,0⟩, -- register 119
  ⟨.mul,118,119⟩, -- register 120
  ⟨.normalize,120,0⟩, -- register 121
  ⟨.constant ((ell : Int)),0,0⟩, -- register 122
  ⟨.modularPower (s),122,0⟩, -- register 123
  ⟨.inverse,2,0⟩, -- register 124
  ⟨.mul,123,124⟩, -- register 125
  ⟨.normalize,125,0⟩, -- register 126
  ⟨.constant ((s : Int)),0,0⟩, -- register 127
  ⟨.mul,127,54⟩, -- register 128
  ⟨.mul,128,126⟩, -- register 129
  ⟨.constant (12),0,0⟩, -- register 130
  ⟨.inverse,130,0⟩, -- register 131
  ⟨.mul,129,131⟩, -- register 132
  ⟨.normalize,132,0⟩, -- register 133
  ⟨.neg,133,0⟩, -- register 134
  ⟨.partialDerivative (1) (0),126,121⟩, -- register 135
  ⟨.mul,134,135⟩, -- register 136
  ⟨.constant ((ell : Int)),0,0⟩, -- register 137
  ⟨.partialDerivative (0) (1),126,121⟩, -- register 138
  ⟨.mul,137,138⟩, -- register 139
  ⟨.inverse,139,0⟩, -- register 140
  ⟨.mul,136,140⟩, -- register 141
  ⟨.normalize,141,0⟩, -- register 142
  ⟨.neg,116,0⟩, -- register 143
  ⟨.mul,143,142⟩, -- register 144
  ⟨.inverse,121,0⟩, -- register 145
  ⟨.mul,144,145⟩, -- register 146
  ⟨.normalize,146,0⟩, -- register 147
  ⟨.constant ((-3)),0,0⟩, -- register 148
  ⟨.constant ((ell : Int)),0,0⟩, -- register 149
  ⟨.modularPower (4),149,0⟩, -- register 150
  ⟨.mul,148,150⟩, -- register 151
  ⟨.mul,151,116⟩, -- register 152
  ⟨.normalize,152,0⟩, -- register 153
  ⟨.constant ((-2)),0,0⟩, -- register 154
  ⟨.constant ((ell : Int)),0,0⟩, -- register 155
  ⟨.modularPower (6),155,0⟩, -- register 156
  ⟨.mul,154,156⟩, -- register 157
  ⟨.mul,157,147⟩, -- register 158
  ⟨.normalize,158,0⟩, -- register 159
  ⟨.constant ((-(ell : Int))),0,0⟩, -- register 160
  ⟨.mul,160,54⟩, -- register 161
  ⟨.constant (2),0,0⟩, -- register 162
  ⟨.inverse,162,0⟩, -- register 163
  ⟨.mul,161,163⟩, -- register 164
  ⟨.normalize,164,0⟩, -- register 165
]

def csharpRegularStart : Nat := 46
def csharpRegularOutputs : List Nat := [153, 159, 165]

theorem pythonPrepare_count (ell s : Nat) : (pythonPrepareCode ell s).length=41 := rfl

theorem pythonPrepare_scoped (ell s : Nat) : Scoped 3 (pythonPrepareCode ell s) := by
  simp [pythonPrepareCode,Scoped,references]

theorem pythonExceptional_count (ell s : Nat) : (pythonExceptionalCode ell s).length=26 := rfl

theorem pythonExceptional_scoped (ell s : Nat) : Scoped 44 (pythonExceptionalCode ell s) := by
  simp [pythonExceptionalCode,Scoped,references]

theorem pythonSigns_count (ell s : Nat) : (pythonSignsCode ell s).length=18 := rfl

theorem pythonSigns_scoped (ell s : Nat) : Scoped 71 (pythonSignsCode ell s) := by
  simp [pythonSignsCode,Scoped,references]

theorem pythonRegular_count (ell s : Nat) : (pythonRegularCode ell s).length=119 := rfl

theorem pythonRegular_scoped (ell s : Nat) : Scoped 44 (pythonRegularCode ell s) := by
  simp [pythonRegularCode,Scoped,references]

theorem csharpPrepare_count (ell s : Nat) : (csharpPrepareCode ell s).length=43 := rfl

theorem csharpPrepare_scoped (ell s : Nat) : Scoped 3 (csharpPrepareCode ell s) := by
  simp [csharpPrepareCode,Scoped,references]

theorem csharpExceptional_count (ell s : Nat) : (csharpExceptionalCode ell s).length=27 := rfl

theorem csharpExceptional_scoped (ell s : Nat) : Scoped 46 (csharpExceptionalCode ell s) := by
  simp [csharpExceptionalCode,Scoped,references]

theorem csharpSigns_count (ell s : Nat) : (csharpSignsCode ell s).length=18 := rfl

theorem csharpSigns_scoped (ell s : Nat) : Scoped 74 (csharpSignsCode ell s) := by
  simp [csharpSignsCode,Scoped,references]

theorem csharpRegular_count (ell s : Nat) : (csharpRegularCode ell s).length=120 := rfl

theorem csharpRegular_scoped (ell s : Nat) : Scoped 46 (csharpRegularCode ell s) := by
  simp [csharpRegularCode,Scoped,references]

end Cryptopals.SEAClassicTargetProgram
