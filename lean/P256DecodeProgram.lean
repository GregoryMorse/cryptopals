import WordRegisterMachine

set_option autoImplicit false

/-! Complete generated public word arithmetic. Fixed virtual slots
15..18, 19..22 and 23..26 denote left/right/output words. Every
arithmetic instruction and original source line is retained.
Regeneration: python scripts/generate_p256_public_lean.py. -/
namespace Cryptopals.P256DecodeProgram

open WordRegisterMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .mov (.reg 15) 4, -- source line 519
  .mov (.reg 16) 5, -- source line 520
  .mov (.reg 17) 6, -- source line 521
  .mov (.reg 18) 7, -- source line 522
  .clear 8, -- source line 523
  .mov (.reg 4) 0, -- source line 527
  .mov (.reg 4) 11, -- source line 528
  .shl 32 4, -- source line 529
  .mul (.imm 18446744069414584321), -- source line 530
  .shr 32 11, -- source line 531
  .add (.reg 4) 5, -- source line 532
  .adc (.reg 11) 6, -- source line 533
  .adc (.reg 0) 7, -- source line 534
  .adc (.reg 1) 8, -- source line 535
  .clear 9, -- source line 536
  .mov (.reg 5) 0, -- source line 538
  .mov (.reg 5) 11, -- source line 539
  .shl 32 5, -- source line 540
  .mul (.imm 18446744069414584321), -- source line 541
  .shr 32 11, -- source line 542
  .add (.reg 5) 6, -- source line 543
  .adc (.reg 11) 7, -- source line 544
  .adc (.reg 0) 8, -- source line 545
  .adc (.reg 1) 9, -- source line 546
  .clear 4, -- source line 547
  .mov (.reg 6) 0, -- source line 549
  .mov (.reg 6) 11, -- source line 550
  .shl 32 6, -- source line 551
  .mul (.imm 18446744069414584321), -- source line 552
  .shr 32 11, -- source line 553
  .add (.reg 6) 7, -- source line 554
  .adc (.reg 11) 8, -- source line 555
  .adc (.reg 0) 9, -- source line 556
  .adc (.reg 1) 4, -- source line 557
  .clear 5, -- source line 558
  .mov (.reg 7) 0, -- source line 560
  .mov (.reg 7) 11, -- source line 561
  .shl 32 7, -- source line 562
  .mul (.imm 18446744069414584321), -- source line 563
  .shr 32 11, -- source line 564
  .add (.reg 7) 8, -- source line 565
  .adc (.reg 11) 9, -- source line 566
  .adc (.reg 0) 4, -- source line 567
  .adc (.reg 1) 5, -- source line 568
  .mov (.reg 8) 13, -- source line 570
  .mov (.reg 9) 7, -- source line 571
  .mov (.reg 4) 10, -- source line 572
  .mov (.reg 5) 11, -- source line 573
  .sub (.imm 18446744073709551615) 8, -- source line 575
  .sbb (.imm 4294967295) 9, -- source line 576
  .sbb (.imm 0) 4, -- source line 577
  .sbb (.imm 18446744069414584321) 5, -- source line 578
  .cmov (.reg 13) 8, -- source line 580
  .cmov (.reg 7) 9, -- source line 581
  .cmov (.reg 10) 4, -- source line 582
  .cmov (.reg 11) 5, -- source line 583
  .mov (.reg 8) 23, -- source line 585
  .mov (.reg 9) 24, -- source line 586
  .mov (.reg 4) 25, -- source line 587
  .mov (.reg 5) 26 -- source line 588
]

def loads : List Instruction := [
  .mov (.reg 15) 4,
  .mov (.reg 16) 5,
  .mov (.reg 17) 6,
  .mov (.reg 18) 7,
  .clear 8
]

def fold0 : List Instruction := [
  .mov (.reg 4) 0,
  .mov (.reg 4) 11,
  .shl 32 4,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 4) 5,
  .adc (.reg 11) 6,
  .adc (.reg 0) 7,
  .adc (.reg 1) 8
]

def clear0 : List Instruction := [
  .clear 9
]

def fold1 : List Instruction := [
  .mov (.reg 5) 0,
  .mov (.reg 5) 11,
  .shl 32 5,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 5) 6,
  .adc (.reg 11) 7,
  .adc (.reg 0) 8,
  .adc (.reg 1) 9
]

def clear1 : List Instruction := [
  .clear 4
]

def fold2 : List Instruction := [
  .mov (.reg 6) 0,
  .mov (.reg 6) 11,
  .shl 32 6,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 6) 7,
  .adc (.reg 11) 8,
  .adc (.reg 0) 9,
  .adc (.reg 1) 4
]

def clear2 : List Instruction := [
  .clear 5
]

def fold3 : List Instruction := [
  .mov (.reg 7) 0,
  .mov (.reg 7) 11,
  .shl 32 7,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 7) 8,
  .adc (.reg 11) 9,
  .adc (.reg 0) 4,
  .adc (.reg 1) 5
]

def select : List Instruction := [
  .mov (.reg 8) 13,
  .mov (.reg 9) 7,
  .mov (.reg 4) 10,
  .mov (.reg 5) 11,
  .sub (.imm 18446744073709551615) 8,
  .sbb (.imm 4294967295) 9,
  .sbb (.imm 0) 4,
  .sbb (.imm 18446744069414584321) 5,
  .cmov (.reg 13) 8,
  .cmov (.reg 7) 9,
  .cmov (.reg 10) 4,
  .cmov (.reg 11) 5
]

def stores : List Instruction := [
  .mov (.reg 8) 23,
  .mov (.reg 9) 24,
  .mov (.reg 4) 25,
  .mov (.reg 5) 26
]

set_option maxRecDepth 4096 in
theorem instruction_count : program.length = 60 := by rfl

set_option maxRecDepth 4096 in
theorem partition_exact : program = loads ++ fold0 ++ clear0 ++ fold1 ++ clear1 ++ fold2 ++ clear2 ++ fold3 ++ select ++ stores := by rfl

end Cryptopals.P256DecodeProgram
