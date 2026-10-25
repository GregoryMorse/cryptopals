import WordRegisterControl

set_option autoImplicit false

/-! Literal pure arithmetic, including every flag and conditional move. -/
namespace Cryptopals.P256SubProgram

open WordRegisterControl

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .core (.clear 0), -- source line 1301
  .core (.sub (.reg 10) 6), -- source line 1302
  .core (.sbb (.reg 11) 7), -- source line 1303
  .core (.sbb (.reg 12) 8), -- source line 1304
  .core (.sbb (.reg 13) 9), -- source line 1305
  .core (.sbb (.imm 0) 0), -- source line 1306
  .core (.mov (.reg 6) 2), -- source line 1308
  .core (.mov (.reg 7) 3), -- source line 1309
  .core (.mov (.reg 8) 4), -- source line 1310
  .core (.mov (.reg 9) 5), -- source line 1311
  .core (.add (.imm 18446744073709551615) 6), -- source line 1313
  .core (.adc (.imm 4294967295) 7), -- source line 1314
  .core (.adc (.imm 0) 8), -- source line 1315
  .core (.adc (.imm 18446744069414584321) 9), -- source line 1316
  .core (.adc (.imm 0) 0), -- source line 1317
  .cmovNe (.reg 2) 6, -- source line 1319
  .cmovNe (.reg 3) 7, -- source line 1320
  .cmovNe (.reg 4) 8, -- source line 1321
  .cmovNe (.reg 5) 9 -- source line 1322
]

def subPrefix : List WordRegisterMachine.Instruction := [
  .clear 0, -- source line 1301
  .sub (.reg 10) 6, -- source line 1302
  .sbb (.reg 11) 7, -- source line 1303
  .sbb (.reg 12) 8, -- source line 1304
  .sbb (.reg 13) 9, -- source line 1305
  .sbb (.imm 0) 0, -- source line 1306
  .mov (.reg 6) 2, -- source line 1308
  .mov (.reg 7) 3, -- source line 1309
  .mov (.reg 8) 4, -- source line 1310
  .mov (.reg 9) 5 -- source line 1311
]

def addPrefix : List WordRegisterMachine.Instruction := [
  .add (.imm 18446744073709551615) 6, -- source line 1313
  .adc (.imm 4294967295) 7, -- source line 1314
  .adc (.imm 0) 8, -- source line 1315
  .adc (.imm 18446744069414584321) 9, -- source line 1316
  .adc (.imm 0) 0 -- source line 1317
]

def selection : List Instruction := [
  .cmovNe (.reg 2) 6, -- source line 1319
  .cmovNe (.reg 3) 7, -- source line 1320
  .cmovNe (.reg 4) 8, -- source line 1321
  .cmovNe (.reg 5) 9 -- source line 1322
]

theorem instruction_count : program.length = 19 := rfl

theorem partitions_exact : program = subPrefix.map Instruction.core ++ addPrefix.map Instruction.core ++ selection := rfl

end Cryptopals.P256SubProgram
