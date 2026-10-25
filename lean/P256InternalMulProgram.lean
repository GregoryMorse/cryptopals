import WordRegisterMachine

set_option autoImplicit false

/-! Generated pure arithmetic program data from the pinned Go 1.8.1 listing.
Regeneration: python scripts/generate_p256_internal_mul_lean.py.
Every instruction is retained; only calling-convention setup/RET are outside
the word program. AX=0, DX=1; physical register names appear below. -/
namespace Cryptopals.P256InternalMulProgram

open WordRegisterMachine

def ax : Nat := 0
def dx : Nat := 1
def bx : Nat := 2
def cx : Nat := 3
def r8 : Nat := 4
def r9 : Nat := 5
def r10 : Nat := 6
def r11 : Nat := 7
def r12 : Nat := 8
def r13 : Nat := 9
def r14 : Nat := 10
def r15 : Nat := 11
def di : Nat := 12
def si : Nat := 13
def bp : Nat := 14

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .mov (.reg 6) 0, -- source line 1327
  .mul (.reg 10), -- source line 1328
  .mov (.reg 0) 2, -- source line 1329
  .mov (.reg 1) 3, -- source line 1330
  .mov (.reg 6) 0, -- source line 1332
  .mul (.reg 11), -- source line 1333
  .add (.reg 0) 3, -- source line 1334
  .adc (.imm 0) 1, -- source line 1335
  .mov (.reg 1) 4, -- source line 1336
  .mov (.reg 6) 0, -- source line 1338
  .mul (.reg 12), -- source line 1339
  .add (.reg 0) 4, -- source line 1340
  .adc (.imm 0) 1, -- source line 1341
  .mov (.reg 1) 5, -- source line 1342
  .mov (.reg 6) 0, -- source line 1344
  .mul (.reg 13), -- source line 1345
  .add (.reg 0) 5, -- source line 1346
  .adc (.imm 0) 1, -- source line 1347
  .mov (.reg 1) 6, -- source line 1348
  .mov (.reg 7) 0, -- source line 1350
  .mul (.reg 10), -- source line 1351
  .add (.reg 0) 3, -- source line 1352
  .adc (.imm 0) 1, -- source line 1353
  .mov (.reg 1) 14, -- source line 1354
  .mov (.reg 7) 0, -- source line 1356
  .mul (.reg 11), -- source line 1357
  .add (.reg 14) 4, -- source line 1358
  .adc (.imm 0) 1, -- source line 1359
  .add (.reg 0) 4, -- source line 1360
  .adc (.imm 0) 1, -- source line 1361
  .mov (.reg 1) 14, -- source line 1362
  .mov (.reg 7) 0, -- source line 1364
  .mul (.reg 12), -- source line 1365
  .add (.reg 14) 5, -- source line 1366
  .adc (.imm 0) 1, -- source line 1367
  .add (.reg 0) 5, -- source line 1368
  .adc (.imm 0) 1, -- source line 1369
  .mov (.reg 1) 14, -- source line 1370
  .mov (.reg 7) 0, -- source line 1372
  .mul (.reg 13), -- source line 1373
  .add (.reg 14) 6, -- source line 1374
  .adc (.imm 0) 1, -- source line 1375
  .add (.reg 0) 6, -- source line 1376
  .adc (.imm 0) 1, -- source line 1377
  .mov (.reg 1) 7, -- source line 1378
  .mov (.reg 8) 0, -- source line 1380
  .mul (.reg 10), -- source line 1381
  .add (.reg 0) 4, -- source line 1382
  .adc (.imm 0) 1, -- source line 1383
  .mov (.reg 1) 14, -- source line 1384
  .mov (.reg 8) 0, -- source line 1386
  .mul (.reg 11), -- source line 1387
  .add (.reg 14) 5, -- source line 1388
  .adc (.imm 0) 1, -- source line 1389
  .add (.reg 0) 5, -- source line 1390
  .adc (.imm 0) 1, -- source line 1391
  .mov (.reg 1) 14, -- source line 1392
  .mov (.reg 8) 0, -- source line 1394
  .mul (.reg 12), -- source line 1395
  .add (.reg 14) 6, -- source line 1396
  .adc (.imm 0) 1, -- source line 1397
  .add (.reg 0) 6, -- source line 1398
  .adc (.imm 0) 1, -- source line 1399
  .mov (.reg 1) 14, -- source line 1400
  .mov (.reg 8) 0, -- source line 1402
  .mul (.reg 13), -- source line 1403
  .add (.reg 14) 7, -- source line 1404
  .adc (.imm 0) 1, -- source line 1405
  .add (.reg 0) 7, -- source line 1406
  .adc (.imm 0) 1, -- source line 1407
  .mov (.reg 1) 8, -- source line 1408
  .mov (.reg 9) 0, -- source line 1410
  .mul (.reg 10), -- source line 1411
  .add (.reg 0) 5, -- source line 1412
  .adc (.imm 0) 1, -- source line 1413
  .mov (.reg 1) 14, -- source line 1414
  .mov (.reg 9) 0, -- source line 1416
  .mul (.reg 11), -- source line 1417
  .add (.reg 14) 6, -- source line 1418
  .adc (.imm 0) 1, -- source line 1419
  .add (.reg 0) 6, -- source line 1420
  .adc (.imm 0) 1, -- source line 1421
  .mov (.reg 1) 14, -- source line 1422
  .mov (.reg 9) 0, -- source line 1424
  .mul (.reg 12), -- source line 1425
  .add (.reg 14) 7, -- source line 1426
  .adc (.imm 0) 1, -- source line 1427
  .add (.reg 0) 7, -- source line 1428
  .adc (.imm 0) 1, -- source line 1429
  .mov (.reg 1) 14, -- source line 1430
  .mov (.reg 9) 0, -- source line 1432
  .mul (.reg 13), -- source line 1433
  .add (.reg 14) 8, -- source line 1434
  .adc (.imm 0) 1, -- source line 1435
  .add (.reg 0) 8, -- source line 1436
  .adc (.imm 0) 1, -- source line 1437
  .mov (.reg 1) 9, -- source line 1438
  .mov (.reg 2) 0, -- source line 1440
  .mov (.reg 2) 14, -- source line 1441
  .shl 32 2, -- source line 1442
  .mul (.imm 18446744069414584321), -- source line 1443
  .shr 32 14, -- source line 1444
  .add (.reg 2) 3, -- source line 1445
  .adc (.reg 14) 4, -- source line 1446
  .adc (.reg 0) 5, -- source line 1447
  .adc (.imm 0) 1, -- source line 1448
  .mov (.reg 1) 2, -- source line 1449
  .mov (.reg 3) 0, -- source line 1451
  .mov (.reg 3) 14, -- source line 1452
  .shl 32 3, -- source line 1453
  .mul (.imm 18446744069414584321), -- source line 1454
  .shr 32 14, -- source line 1455
  .add (.reg 3) 4, -- source line 1456
  .adc (.reg 14) 5, -- source line 1457
  .adc (.reg 0) 2, -- source line 1458
  .adc (.imm 0) 1, -- source line 1459
  .mov (.reg 1) 3, -- source line 1460
  .mov (.reg 4) 0, -- source line 1462
  .mov (.reg 4) 14, -- source line 1463
  .shl 32 4, -- source line 1464
  .mul (.imm 18446744069414584321), -- source line 1465
  .shr 32 14, -- source line 1466
  .add (.reg 4) 5, -- source line 1467
  .adc (.reg 14) 2, -- source line 1468
  .adc (.reg 0) 3, -- source line 1469
  .adc (.imm 0) 1, -- source line 1470
  .mov (.reg 1) 4, -- source line 1471
  .mov (.reg 5) 0, -- source line 1473
  .mov (.reg 5) 14, -- source line 1474
  .shl 32 5, -- source line 1475
  .mul (.imm 18446744069414584321), -- source line 1476
  .shr 32 14, -- source line 1477
  .add (.reg 5) 2, -- source line 1478
  .adc (.reg 14) 3, -- source line 1479
  .adc (.reg 0) 4, -- source line 1480
  .adc (.imm 0) 1, -- source line 1481
  .mov (.reg 1) 5, -- source line 1482
  .mov (.imm 0) 14, -- source line 1483
  .adc (.reg 2) 6, -- source line 1485
  .adc (.reg 3) 7, -- source line 1486
  .adc (.reg 4) 8, -- source line 1487
  .adc (.reg 5) 9, -- source line 1488
  .adc (.imm 0) 14, -- source line 1489
  .mov (.reg 6) 2, -- source line 1491
  .mov (.reg 7) 3, -- source line 1492
  .mov (.reg 8) 4, -- source line 1493
  .mov (.reg 9) 5, -- source line 1494
  .sub (.imm 18446744073709551615) 6, -- source line 1496
  .sbb (.imm 4294967295) 7, -- source line 1497
  .sbb (.imm 0) 8, -- source line 1498
  .sbb (.imm 18446744069414584321) 9, -- source line 1499
  .sbb (.imm 0) 14, -- source line 1500
  .cmov (.reg 2) 6, -- source line 1502
  .cmov (.reg 3) 7, -- source line 1503
  .cmov (.reg 4) 8, -- source line 1504
  .cmov (.reg 5) 9 -- source line 1505
]

def row0 : List Instruction := [
  .mov (.reg 6) 0,
  .mul (.reg 10),
  .mov (.reg 0) 2,
  .mov (.reg 1) 3,
  .mov (.reg 6) 0,
  .mul (.reg 11),
  .add (.reg 0) 3,
  .adc (.imm 0) 1,
  .mov (.reg 1) 4,
  .mov (.reg 6) 0,
  .mul (.reg 12),
  .add (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 5,
  .mov (.reg 6) 0,
  .mul (.reg 13),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 6
]

def row1 : List Instruction := [
  .mov (.reg 7) 0,
  .mul (.reg 10),
  .add (.reg 0) 3,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 7) 0,
  .mul (.reg 11),
  .add (.reg 14) 4,
  .adc (.imm 0) 1,
  .add (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 7) 0,
  .mul (.reg 12),
  .add (.reg 14) 5,
  .adc (.imm 0) 1,
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 7) 0,
  .mul (.reg 13),
  .add (.reg 14) 6,
  .adc (.imm 0) 1,
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 7
]

def row2 : List Instruction := [
  .mov (.reg 8) 0,
  .mul (.reg 10),
  .add (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 8) 0,
  .mul (.reg 11),
  .add (.reg 14) 5,
  .adc (.imm 0) 1,
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 8) 0,
  .mul (.reg 12),
  .add (.reg 14) 6,
  .adc (.imm 0) 1,
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 8) 0,
  .mul (.reg 13),
  .add (.reg 14) 7,
  .adc (.imm 0) 1,
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 8
]

def row3 : List Instruction := [
  .mov (.reg 9) 0,
  .mul (.reg 10),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 9) 0,
  .mul (.reg 11),
  .add (.reg 14) 6,
  .adc (.imm 0) 1,
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 9) 0,
  .mul (.reg 12),
  .add (.reg 14) 7,
  .adc (.imm 0) 1,
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 14,
  .mov (.reg 9) 0,
  .mul (.reg 13),
  .add (.reg 14) 8,
  .adc (.imm 0) 1,
  .add (.reg 0) 8,
  .adc (.imm 0) 1,
  .mov (.reg 1) 9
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
  .adc (.reg 2) 6,
  .adc (.reg 3) 7,
  .adc (.reg 4) 8,
  .adc (.reg 5) 9,
  .adc (.imm 0) 14,
  .mov (.reg 6) 2,
  .mov (.reg 7) 3,
  .mov (.reg 8) 4,
  .mov (.reg 9) 5,
  .sub (.imm 18446744073709551615) 6,
  .sbb (.imm 4294967295) 7,
  .sbb (.imm 0) 8,
  .sbb (.imm 18446744069414584321) 9,
  .sbb (.imm 0) 14,
  .cmov (.reg 2) 6,
  .cmov (.reg 3) 7,
  .cmov (.reg 4) 8,
  .cmov (.reg 5) 9
]

set_option maxRecDepth 4096 in
theorem instruction_count : program.length = 156 := by rfl

set_option maxRecDepth 4096 in
theorem partition_exact : program = row0 ++ row1 ++ row2 ++ row3 ++ fold0 ++ fold1 ++ fold2 ++ fold3 ++ finish := by rfl

end Cryptopals.P256InternalMulProgram
