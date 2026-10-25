import WordRegisterMachine

set_option autoImplicit false

/-! Complete generated square-program arithmetic, retaining every source
instruction. Self-XOR is the proved clear operation. Virtual slots 15..18
and 19..22 denote input/output words; no native pointer/ABI claim is made.
Regeneration: python scripts/generate_p256_square_lean.py. -/
namespace Cryptopals.P256InternalSquareProgram

open WordRegisterMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .mov (.reg 6) 0, -- source line 1511
  .mul (.reg 7), -- source line 1512
  .mov (.reg 0) 3, -- source line 1513
  .mov (.reg 1) 4, -- source line 1514
  .mov (.reg 6) 0, -- source line 1516
  .mul (.reg 8), -- source line 1517
  .add (.reg 0) 4, -- source line 1518
  .adc (.imm 0) 1, -- source line 1519
  .mov (.reg 1) 5, -- source line 1520
  .mov (.reg 6) 0, -- source line 1522
  .mul (.reg 9), -- source line 1523
  .add (.reg 0) 5, -- source line 1524
  .adc (.imm 0) 1, -- source line 1525
  .mov (.reg 1) 10, -- source line 1526
  .mov (.reg 7) 0, -- source line 1528
  .mul (.reg 8), -- source line 1529
  .add (.reg 0) 5, -- source line 1530
  .adc (.imm 0) 1, -- source line 1531
  .mov (.reg 1) 14, -- source line 1532
  .mov (.reg 7) 0, -- source line 1534
  .mul (.reg 9), -- source line 1535
  .add (.reg 14) 10, -- source line 1536
  .adc (.imm 0) 1, -- source line 1537
  .add (.reg 0) 10, -- source line 1538
  .adc (.imm 0) 1, -- source line 1539
  .mov (.reg 1) 11, -- source line 1540
  .mov (.reg 8) 0, -- source line 1542
  .mul (.reg 9), -- source line 1543
  .add (.reg 0) 11, -- source line 1544
  .adc (.imm 0) 1, -- source line 1545
  .mov (.reg 1) 12, -- source line 1546
  .clear 13, -- source line 1547
  .add (.reg 3) 3, -- source line 1549
  .adc (.reg 4) 4, -- source line 1550
  .adc (.reg 5) 5, -- source line 1551
  .adc (.reg 10) 10, -- source line 1552
  .adc (.reg 11) 11, -- source line 1553
  .adc (.reg 12) 12, -- source line 1554
  .adc (.imm 0) 13, -- source line 1555
  .mov (.reg 6) 0, -- source line 1557
  .mul (.reg 0), -- source line 1558
  .mov (.reg 0) 2, -- source line 1559
  .mov (.reg 1) 6, -- source line 1560
  .mov (.reg 7) 0, -- source line 1562
  .mul (.reg 0), -- source line 1563
  .add (.reg 6) 3, -- source line 1564
  .adc (.reg 0) 4, -- source line 1565
  .adc (.imm 0) 1, -- source line 1566
  .mov (.reg 1) 6, -- source line 1567
  .mov (.reg 8) 0, -- source line 1569
  .mul (.reg 0), -- source line 1570
  .add (.reg 6) 5, -- source line 1571
  .adc (.reg 0) 10, -- source line 1572
  .adc (.imm 0) 1, -- source line 1573
  .mov (.reg 1) 6, -- source line 1574
  .mov (.reg 9) 0, -- source line 1576
  .mul (.reg 0), -- source line 1577
  .add (.reg 6) 11, -- source line 1578
  .adc (.reg 0) 12, -- source line 1579
  .adc (.reg 1) 13, -- source line 1580
  .mov (.reg 2) 0, -- source line 1582
  .mov (.reg 2) 14, -- source line 1583
  .shl 32 2, -- source line 1584
  .mul (.imm 18446744069414584321), -- source line 1585
  .shr 32 14, -- source line 1586
  .add (.reg 2) 3, -- source line 1587
  .adc (.reg 14) 4, -- source line 1588
  .adc (.reg 0) 5, -- source line 1589
  .adc (.imm 0) 1, -- source line 1590
  .mov (.reg 1) 2, -- source line 1591
  .mov (.reg 3) 0, -- source line 1593
  .mov (.reg 3) 14, -- source line 1594
  .shl 32 3, -- source line 1595
  .mul (.imm 18446744069414584321), -- source line 1596
  .shr 32 14, -- source line 1597
  .add (.reg 3) 4, -- source line 1598
  .adc (.reg 14) 5, -- source line 1599
  .adc (.reg 0) 2, -- source line 1600
  .adc (.imm 0) 1, -- source line 1601
  .mov (.reg 1) 3, -- source line 1602
  .mov (.reg 4) 0, -- source line 1604
  .mov (.reg 4) 14, -- source line 1605
  .shl 32 4, -- source line 1606
  .mul (.imm 18446744069414584321), -- source line 1607
  .shr 32 14, -- source line 1608
  .add (.reg 4) 5, -- source line 1609
  .adc (.reg 14) 2, -- source line 1610
  .adc (.reg 0) 3, -- source line 1611
  .adc (.imm 0) 1, -- source line 1612
  .mov (.reg 1) 4, -- source line 1613
  .mov (.reg 5) 0, -- source line 1615
  .mov (.reg 5) 14, -- source line 1616
  .shl 32 5, -- source line 1617
  .mul (.imm 18446744069414584321), -- source line 1618
  .shr 32 14, -- source line 1619
  .add (.reg 5) 2, -- source line 1620
  .adc (.reg 14) 3, -- source line 1621
  .adc (.reg 0) 4, -- source line 1622
  .adc (.imm 0) 1, -- source line 1623
  .mov (.reg 1) 5, -- source line 1624
  .mov (.imm 0) 14, -- source line 1625
  .adc (.reg 2) 10, -- source line 1627
  .adc (.reg 3) 11, -- source line 1628
  .adc (.reg 4) 12, -- source line 1629
  .adc (.reg 5) 13, -- source line 1630
  .adc (.imm 0) 14, -- source line 1631
  .mov (.reg 10) 6, -- source line 1633
  .mov (.reg 11) 7, -- source line 1634
  .mov (.reg 12) 8, -- source line 1635
  .mov (.reg 13) 9, -- source line 1636
  .sub (.imm 18446744073709551615) 6, -- source line 1638
  .sbb (.imm 4294967295) 7, -- source line 1639
  .sbb (.imm 0) 8, -- source line 1640
  .sbb (.imm 18446744069414584321) 9, -- source line 1641
  .sbb (.imm 0) 14, -- source line 1642
  .cmov (.reg 10) 6, -- source line 1644
  .cmov (.reg 11) 7, -- source line 1645
  .cmov (.reg 12) 8, -- source line 1646
  .cmov (.reg 13) 9 -- source line 1647
]

def cross0 : List Instruction := [
  .mov (.reg 6) 0,
  .mul (.reg 7),
  .mov (.reg 0) 3,
  .mov (.reg 1) 4,
  .mov (.reg 6) 0,
  .mul (.reg 8),
  .add (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 5,
  .mov (.reg 6) 0,
  .mul (.reg 9),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 10
]

def cross1 : List Instruction := [
  .mov (.reg 7) 0,
  .mul (.reg 8),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 7) 0,
  .mul (.reg 9),
  .add (.reg 14) 10,
  .adc (.imm 0) 1,
  .add (.reg 0) 10,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11
]

def cross2 : List Instruction := [
  .mov (.reg 8) 0,
  .mul (.reg 9),
  .add (.reg 0) 11,
  .adc (.imm 0) 1,
  .mov (.reg 1) 12
]

def double : List Instruction := [
  .clear 13,
  .add (.reg 3) 3,
  .adc (.reg 4) 4,
  .adc (.reg 5) 5,
  .adc (.reg 10) 10,
  .adc (.reg 11) 11,
  .adc (.reg 12) 12,
  .adc (.imm 0) 13
]

def diagonal0 : List Instruction := [
  .mov (.reg 6) 0,
  .mul (.reg 0),
  .mov (.reg 0) 2,
  .mov (.reg 1) 6
]

def diagonal1 : List Instruction := [
  .mov (.reg 7) 0,
  .mul (.reg 0),
  .add (.reg 6) 3,
  .adc (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 6
]

def diagonal2 : List Instruction := [
  .mov (.reg 8) 0,
  .mul (.reg 0),
  .add (.reg 6) 5,
  .adc (.reg 0) 10,
  .adc (.imm 0) 1,
  .mov (.reg 1) 6
]

def diagonal3 : List Instruction := [
  .mov (.reg 9) 0,
  .mul (.reg 0),
  .add (.reg 6) 11,
  .adc (.reg 0) 12,
  .adc (.reg 1) 13
]

def fold0 : List Instruction := [
  .mov (.reg 2) 0,
  .mov (.reg 2) 14,
  .shl 32 2,
  .mul (.imm 18446744069414584321),
  .shr 32 14,
  .add (.reg 2) 3,
  .adc (.reg 14) 4,
  .adc (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 2
]

def fold1 : List Instruction := [
  .mov (.reg 3) 0,
  .mov (.reg 3) 14,
  .shl 32 3,
  .mul (.imm 18446744069414584321),
  .shr 32 14,
  .add (.reg 3) 4,
  .adc (.reg 14) 5,
  .adc (.reg 0) 2,
  .adc (.imm 0) 1,
  .mov (.reg 1) 3
]

def fold2 : List Instruction := [
  .mov (.reg 4) 0,
  .mov (.reg 4) 14,
  .shl 32 4,
  .mul (.imm 18446744069414584321),
  .shr 32 14,
  .add (.reg 4) 5,
  .adc (.reg 14) 2,
  .adc (.reg 0) 3,
  .adc (.imm 0) 1,
  .mov (.reg 1) 4
]

def fold3 : List Instruction := [
  .mov (.reg 5) 0,
  .mov (.reg 5) 14,
  .shl 32 5,
  .mul (.imm 18446744069414584321),
  .shr 32 14,
  .add (.reg 5) 2,
  .adc (.reg 14) 3,
  .adc (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 5
]

def finish : List Instruction := [
  .mov (.imm 0) 14,
  .adc (.reg 2) 10,
  .adc (.reg 3) 11,
  .adc (.reg 4) 12,
  .adc (.reg 5) 13,
  .adc (.imm 0) 14,
  .mov (.reg 10) 6,
  .mov (.reg 11) 7,
  .mov (.reg 12) 8,
  .mov (.reg 13) 9,
  .sub (.imm 18446744073709551615) 6,
  .sbb (.imm 4294967295) 7,
  .sbb (.imm 0) 8,
  .sbb (.imm 18446744069414584321) 9,
  .sbb (.imm 0) 14,
  .cmov (.reg 10) 6,
  .cmov (.reg 11) 7,
  .cmov (.reg 12) 8,
  .cmov (.reg 13) 9
]

set_option maxRecDepth 4096 in
theorem instruction_count : program.length = 119 := by rfl

set_option maxRecDepth 4096 in
theorem partition_exact : program = cross0 ++ cross1 ++ cross2 ++ double ++ diagonal0 ++ diagonal1 ++ diagonal2 ++ diagonal3 ++ fold0 ++ fold1 ++ fold2 ++ fold3 ++ finish := by rfl

end Cryptopals.P256InternalSquareProgram
