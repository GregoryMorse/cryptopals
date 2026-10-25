import P256StandaloneNegMachine

set_option autoImplicit false

/-! Every instruction of the actual standalone control. -/
namespace Cryptopals.P256StandaloneNegProgram

open P256StandaloneNegMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .pointer, -- source line 128
  .condition 10, -- source line 129
  .core (.core (.mov (.imm 18446744073709551615) 4)), -- source line 131
  .core (.core (.mov (.imm 4294967295) 5)), -- source line 132
  .core (.core (.mov (.imm 0) 6)), -- source line 133
  .core (.core (.mov (.imm 18446744069414584321) 7)), -- source line 134
  .load 0 9, -- source line 136
  .load 1 13, -- source line 137
  .load 2 3, -- source line 138
  .load 3 11, -- source line 139
  .core (.core (.sub (.reg 9) 4)), -- source line 141
  .core (.core (.sbb (.reg 13) 5)), -- source line 142
  .core (.core (.sbb (.reg 3) 6)), -- source line 143
  .core (.core (.sbb (.reg 11) 7)), -- source line 144
  .core (.test (.reg 10) 10), -- source line 146
  .core (.cmovEq (.reg 9) 4), -- source line 147
  .core (.cmovEq (.reg 13) 5), -- source line 148
  .core (.cmovEq (.reg 3) 6), -- source line 149
  .core (.cmovEq (.reg 11) 7), -- source line 150
  .store 4 0, -- source line 152
  .store 5 1, -- source line 153
  .store 6 2, -- source line 154
  .store 7 3, -- source line 155
  .ret -- source line 157
]

def header : List Instruction := [
  .pointer, -- source line 128
  .condition 10, -- source line 129
  .core (.core (.mov (.imm 18446744073709551615) 4)), -- source line 131
  .core (.core (.mov (.imm 4294967295) 5)), -- source line 132
  .core (.core (.mov (.imm 0) 6)), -- source line 133
  .core (.core (.mov (.imm 18446744069414584321) 7)), -- source line 134
  .load 0 9, -- source line 136
  .load 1 13, -- source line 137
  .load 2 3, -- source line 138
  .load 3 11 -- source line 139
]

def arithmetic : List WordRegisterControl.Instruction := [
  .core (.sub (.reg 9) 4), -- source line 141
  .core (.sbb (.reg 13) 5), -- source line 142
  .core (.sbb (.reg 3) 6), -- source line 143
  .core (.sbb (.reg 11) 7), -- source line 144
  .test (.reg 10) 10, -- source line 146
  .cmovEq (.reg 9) 4, -- source line 147
  .cmovEq (.reg 13) 5, -- source line 148
  .cmovEq (.reg 3) 6, -- source line 149
  .cmovEq (.reg 11) 7 -- source line 150
]

def subtraction : List WordRegisterMachine.Instruction := [
  .sub (.reg 9) 4, -- source line 141
  .sbb (.reg 13) 5, -- source line 142
  .sbb (.reg 3) 6, -- source line 143
  .sbb (.reg 11) 7 -- source line 144
]

def selection : List WordRegisterControl.Instruction := [
  .test (.reg 10) 10, -- source line 146
  .cmovEq (.reg 9) 4, -- source line 147
  .cmovEq (.reg 13) 5, -- source line 148
  .cmovEq (.reg 3) 6, -- source line 149
  .cmovEq (.reg 11) 7 -- source line 150
]

def footer : List Instruction := [
  .store 4 0, -- source line 152
  .store 5 1, -- source line 153
  .store 6 2, -- source line 154
  .store 7 3, -- source line 155
  .ret -- source line 157
]

theorem partitions_exact : program = header ++ arithmetic.map Instruction.core ++ footer := rfl

theorem arithmetic_exact : arithmetic = subtraction.map WordRegisterControl.Instruction.core ++ selection := rfl

theorem operands_checked : program.all checked = true := by decide

theorem instruction_count : program.length = 24 := rfl

end Cryptopals.P256StandaloneNegProgram
