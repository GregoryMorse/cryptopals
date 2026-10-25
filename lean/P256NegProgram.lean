import WordRegisterControl

set_option autoImplicit false

/-! Literal pure arithmetic, including every flag and conditional move. -/
namespace Cryptopals.P256NegProgram

open WordRegisterControl

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .core (.mov (.imm 18446744073709551615) 2), -- source line 1757
  .core (.mov (.imm 4294967295) 3), -- source line 1758
  .core (.mov (.imm 0) 4), -- source line 1759
  .core (.mov (.imm 18446744069414584321) 5), -- source line 1760
  .core (.clear 0), -- source line 1761
  .core (.sub (.reg 6) 2), -- source line 1763
  .core (.sbb (.reg 7) 3), -- source line 1764
  .core (.sbb (.reg 8) 4), -- source line 1765
  .core (.sbb (.reg 9) 5), -- source line 1766
  .core (.sbb (.imm 0) 0), -- source line 1767
  .core (.mov (.reg 2) 10), -- source line 1768
  .core (.mov (.reg 3) 11), -- source line 1769
  .core (.mov (.reg 4) 12), -- source line 1770
  .core (.mov (.reg 5) 13), -- source line 1771
  .core (.add (.imm 18446744073709551615) 2), -- source line 1773
  .core (.adc (.imm 4294967295) 3), -- source line 1774
  .core (.adc (.imm 0) 4), -- source line 1775
  .core (.adc (.imm 18446744069414584321) 5), -- source line 1776
  .core (.adc (.imm 0) 0), -- source line 1777
  .cmovNe (.reg 10) 2, -- source line 1778
  .cmovNe (.reg 11) 3, -- source line 1779
  .cmovNe (.reg 12) 4, -- source line 1780
  .cmovNe (.reg 13) 5, -- source line 1781
  .test (.reg 1) 1, -- source line 1783
  .cmovEq (.reg 6) 2, -- source line 1784
  .cmovEq (.reg 7) 3, -- source line 1785
  .cmovEq (.reg 8) 4, -- source line 1786
  .cmovEq (.reg 9) 5 -- source line 1787
]

def subPrefix : List WordRegisterMachine.Instruction := [
  .mov (.imm 18446744073709551615) 2, -- source line 1757
  .mov (.imm 4294967295) 3, -- source line 1758
  .mov (.imm 0) 4, -- source line 1759
  .mov (.imm 18446744069414584321) 5, -- source line 1760
  .clear 0, -- source line 1761
  .sub (.reg 6) 2, -- source line 1763
  .sbb (.reg 7) 3, -- source line 1764
  .sbb (.reg 8) 4, -- source line 1765
  .sbb (.reg 9) 5, -- source line 1766
  .sbb (.imm 0) 0, -- source line 1767
  .mov (.reg 2) 10, -- source line 1768
  .mov (.reg 3) 11, -- source line 1769
  .mov (.reg 4) 12, -- source line 1770
  .mov (.reg 5) 13 -- source line 1771
]

def addPrefix : List WordRegisterMachine.Instruction := [
  .add (.imm 18446744073709551615) 2, -- source line 1773
  .adc (.imm 4294967295) 3, -- source line 1774
  .adc (.imm 0) 4, -- source line 1775
  .adc (.imm 18446744069414584321) 5, -- source line 1776
  .adc (.imm 0) 0 -- source line 1777
]

def selection : List Instruction := [
  .cmovNe (.reg 10) 2, -- source line 1778
  .cmovNe (.reg 11) 3, -- source line 1779
  .cmovNe (.reg 12) 4, -- source line 1780
  .cmovNe (.reg 13) 5, -- source line 1781
  .test (.reg 1) 1, -- source line 1783
  .cmovEq (.reg 6) 2, -- source line 1784
  .cmovEq (.reg 7) 3, -- source line 1785
  .cmovEq (.reg 8) 4, -- source line 1786
  .cmovEq (.reg 9) 5 -- source line 1787
]

theorem instruction_count : program.length = 28 := rfl

theorem partitions_exact : program = subPrefix.map Instruction.core ++ addPrefix.map Instruction.core ++ selection := rfl

end Cryptopals.P256NegProgram
