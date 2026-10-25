import WordRegisterMachine

set_option autoImplicit false

/-! Both complete 19-instruction inline arithmetic macros. Every
source instruction, carry update, copy and restore is retained.
Regeneration: python scripts/generate_p256_inline_programs.py. -/
namespace Cryptopals.P256InlinePrograms

open WordRegisterMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def addProgram : List Instruction := [
  .clear 0, -- source line 1673
  .add (.reg 10) 6, -- source line 1674
  .adc (.reg 11) 7, -- source line 1675
  .adc (.reg 12) 8, -- source line 1676
  .adc (.reg 13) 9, -- source line 1677
  .adc (.imm 0) 0, -- source line 1678
  .mov (.reg 6) 10, -- source line 1679
  .mov (.reg 7) 11, -- source line 1680
  .mov (.reg 8) 12, -- source line 1681
  .mov (.reg 9) 13, -- source line 1682
  .sub (.imm 18446744073709551615) 10, -- source line 1683
  .sbb (.imm 4294967295) 11, -- source line 1684
  .sbb (.imm 0) 12, -- source line 1685
  .sbb (.imm 18446744069414584321) 13, -- source line 1686
  .sbb (.imm 0) 0, -- source line 1687
  .cmov (.reg 6) 10, -- source line 1688
  .cmov (.reg 7) 11, -- source line 1689
  .cmov (.reg 8) 12, -- source line 1690
  .cmov (.reg 9) 13 -- source line 1691
]

def doubleProgram : List Instruction := [
  .clear 0, -- source line 1652
  .add (.reg 6) 6, -- source line 1653
  .adc (.reg 7) 7, -- source line 1654
  .adc (.reg 8) 8, -- source line 1655
  .adc (.reg 9) 9, -- source line 1656
  .adc (.imm 0) 0, -- source line 1657
  .mov (.reg 6) 10, -- source line 1658
  .mov (.reg 7) 11, -- source line 1659
  .mov (.reg 8) 12, -- source line 1660
  .mov (.reg 9) 13, -- source line 1661
  .sub (.imm 18446744073709551615) 10, -- source line 1662
  .sbb (.imm 4294967295) 11, -- source line 1663
  .sbb (.imm 0) 12, -- source line 1664
  .sbb (.imm 18446744069414584321) 13, -- source line 1665
  .sbb (.imm 0) 0, -- source line 1666
  .cmov (.reg 6) 10, -- source line 1667
  .cmov (.reg 7) 11, -- source line 1668
  .cmov (.reg 8) 12, -- source line 1669
  .cmov (.reg 9) 13 -- source line 1670
]

def addPrefix : List Instruction := [
  .clear 0,
  .add (.reg 10) 6,
  .adc (.reg 11) 7,
  .adc (.reg 12) 8,
  .adc (.reg 13) 9,
  .adc (.imm 0) 0
]

def doublePrefix : List Instruction := [
  .clear 0,
  .add (.reg 6) 6,
  .adc (.reg 7) 7,
  .adc (.reg 8) 8,
  .adc (.reg 9) 9,
  .adc (.imm 0) 0
]

def suffix : List Instruction := [
  .mov (.reg 6) 10,
  .mov (.reg 7) 11,
  .mov (.reg 8) 12,
  .mov (.reg 9) 13,
  .sub (.imm 18446744073709551615) 10,
  .sbb (.imm 4294967295) 11,
  .sbb (.imm 0) 12,
  .sbb (.imm 18446744069414584321) 13,
  .sbb (.imm 0) 0,
  .cmov (.reg 6) 10,
  .cmov (.reg 7) 11,
  .cmov (.reg 8) 12,
  .cmov (.reg 9) 13
]

theorem instruction_counts : addProgram.length = 19 ∧ doubleProgram.length = 19 := ⟨rfl, rfl⟩

theorem partitions_exact : addProgram = addPrefix ++ suffix ∧ doubleProgram = doublePrefix ++ suffix := ⟨rfl, rfl⟩

end Cryptopals.P256InlinePrograms
