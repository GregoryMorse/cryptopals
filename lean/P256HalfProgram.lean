import WordRegisterControl

set_option autoImplicit false

/-! All 20 source instructions of the conditional 257-bit halver. -/
namespace Cryptopals.P256HalfProgram

open WordRegisterControl

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .core (.clear 0), -- source line 2231
  .core (.mov (.reg 6) 10), -- source line 2232
  .core (.mov (.reg 7) 11), -- source line 2233
  .core (.mov (.reg 8) 12), -- source line 2234
  .core (.mov (.reg 9) 13), -- source line 2235
  .core (.add (.imm 18446744073709551615) 6), -- source line 2237
  .core (.adc (.imm 4294967295) 7), -- source line 2238
  .core (.adc (.imm 0) 8), -- source line 2239
  .core (.adc (.imm 18446744069414584321) 9), -- source line 2240
  .core (.adc (.imm 0) 0), -- source line 2241
  .test (.imm 1) 10, -- source line 2242
  .cmovEq (.reg 10) 6, -- source line 2244
  .cmovEq (.reg 11) 7, -- source line 2245
  .cmovEq (.reg 12) 8, -- source line 2246
  .cmovEq (.reg 13) 9, -- source line 2247
  .bitand (.reg 10) 0, -- source line 2248
  .shrd1 (.reg 7) 6, -- source line 2250
  .shrd1 (.reg 8) 7, -- source line 2251
  .shrd1 (.reg 9) 8, -- source line 2252
  .shrd1 (.reg 0) 9 -- source line 2253
]

def corePrefix : List WordRegisterMachine.Instruction := [
  .clear 0, -- source line 2231
  .mov (.reg 6) 10, -- source line 2232
  .mov (.reg 7) 11, -- source line 2233
  .mov (.reg 8) 12, -- source line 2234
  .mov (.reg 9) 13, -- source line 2235
  .add (.imm 18446744073709551615) 6, -- source line 2237
  .adc (.imm 4294967295) 7, -- source line 2238
  .adc (.imm 0) 8, -- source line 2239
  .adc (.imm 18446744069414584321) 9, -- source line 2240
  .adc (.imm 0) 0 -- source line 2241
]

def selection : List Instruction := [
  .test (.imm 1) 10, -- source line 2242
  .cmovEq (.reg 10) 6, -- source line 2244
  .cmovEq (.reg 11) 7, -- source line 2245
  .cmovEq (.reg 12) 8, -- source line 2246
  .cmovEq (.reg 13) 9, -- source line 2247
  .bitand (.reg 10) 0 -- source line 2248
]

def shifts : List Instruction := [
  .shrd1 (.reg 7) 6, -- source line 2250
  .shrd1 (.reg 8) 7, -- source line 2251
  .shrd1 (.reg 9) 8, -- source line 2252
  .shrd1 (.reg 0) 9 -- source line 2253
]

theorem instruction_count : program.length = 20 := rfl

theorem partitions_exact : program = corePrefix.map Instruction.core ++ selection ++ shifts := rfl

end Cryptopals.P256HalfProgram
