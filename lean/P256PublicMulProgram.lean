import WordRegisterMachine

set_option autoImplicit false

/-! Complete generated public word arithmetic. Fixed virtual slots
15..18, 19..22 and 23..26 denote left/right/output words. Every
arithmetic instruction and original source line is retained.
Regeneration: python scripts/generate_p256_public_lean.py. -/
namespace Cryptopals.P256PublicMulProgram

open WordRegisterMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .mov (.reg 19) 10, -- source line 322
  .mov (.reg 15) 0, -- source line 324
  .mul (.reg 10), -- source line 325
  .mov (.reg 0) 4, -- source line 326
  .mov (.reg 1) 5, -- source line 327
  .mov (.reg 16) 0, -- source line 329
  .mul (.reg 10), -- source line 330
  .add (.reg 0) 5, -- source line 331
  .adc (.imm 0) 1, -- source line 332
  .mov (.reg 1) 6, -- source line 333
  .mov (.reg 17) 0, -- source line 335
  .mul (.reg 10), -- source line 336
  .add (.reg 0) 6, -- source line 337
  .adc (.imm 0) 1, -- source line 338
  .mov (.reg 1) 7, -- source line 339
  .mov (.reg 18) 0, -- source line 341
  .mul (.reg 10), -- source line 342
  .add (.reg 0) 7, -- source line 343
  .adc (.imm 0) 1, -- source line 344
  .mov (.reg 1) 8, -- source line 345
  .clear 9, -- source line 346
  .mov (.reg 4) 0, -- source line 348
  .mov (.reg 4) 11, -- source line 349
  .shl 32 4, -- source line 350
  .mul (.imm 18446744069414584321), -- source line 351
  .shr 32 11, -- source line 352
  .add (.reg 4) 5, -- source line 353
  .adc (.reg 11) 6, -- source line 354
  .adc (.reg 0) 7, -- source line 355
  .adc (.reg 1) 8, -- source line 356
  .adc (.imm 0) 9, -- source line 357
  .clear 4, -- source line 358
  .mov (.reg 20) 10, -- source line 360
  .mov (.reg 15) 0, -- source line 362
  .mul (.reg 10), -- source line 363
  .add (.reg 0) 5, -- source line 364
  .adc (.imm 0) 1, -- source line 365
  .mov (.reg 1) 11, -- source line 366
  .mov (.reg 16) 0, -- source line 368
  .mul (.reg 10), -- source line 369
  .add (.reg 11) 6, -- source line 370
  .adc (.imm 0) 1, -- source line 371
  .add (.reg 0) 6, -- source line 372
  .adc (.imm 0) 1, -- source line 373
  .mov (.reg 1) 11, -- source line 374
  .mov (.reg 17) 0, -- source line 376
  .mul (.reg 10), -- source line 377
  .add (.reg 11) 7, -- source line 378
  .adc (.imm 0) 1, -- source line 379
  .add (.reg 0) 7, -- source line 380
  .adc (.imm 0) 1, -- source line 381
  .mov (.reg 1) 11, -- source line 382
  .mov (.reg 18) 0, -- source line 384
  .mul (.reg 10), -- source line 385
  .add (.reg 11) 8, -- source line 386
  .adc (.imm 0) 1, -- source line 387
  .add (.reg 0) 8, -- source line 388
  .adc (.reg 1) 9, -- source line 389
  .adc (.imm 0) 4, -- source line 390
  .mov (.reg 5) 0, -- source line 392
  .mov (.reg 5) 11, -- source line 393
  .shl 32 5, -- source line 394
  .mul (.imm 18446744069414584321), -- source line 395
  .shr 32 11, -- source line 396
  .add (.reg 5) 6, -- source line 397
  .adc (.reg 11) 7, -- source line 398
  .adc (.reg 0) 8, -- source line 399
  .adc (.reg 1) 9, -- source line 400
  .adc (.imm 0) 4, -- source line 401
  .clear 5, -- source line 402
  .mov (.reg 21) 10, -- source line 404
  .mov (.reg 15) 0, -- source line 406
  .mul (.reg 10), -- source line 407
  .add (.reg 0) 6, -- source line 408
  .adc (.imm 0) 1, -- source line 409
  .mov (.reg 1) 11, -- source line 410
  .mov (.reg 16) 0, -- source line 412
  .mul (.reg 10), -- source line 413
  .add (.reg 11) 7, -- source line 414
  .adc (.imm 0) 1, -- source line 415
  .add (.reg 0) 7, -- source line 416
  .adc (.imm 0) 1, -- source line 417
  .mov (.reg 1) 11, -- source line 418
  .mov (.reg 17) 0, -- source line 420
  .mul (.reg 10), -- source line 421
  .add (.reg 11) 8, -- source line 422
  .adc (.imm 0) 1, -- source line 423
  .add (.reg 0) 8, -- source line 424
  .adc (.imm 0) 1, -- source line 425
  .mov (.reg 1) 11, -- source line 426
  .mov (.reg 18) 0, -- source line 428
  .mul (.reg 10), -- source line 429
  .add (.reg 11) 9, -- source line 430
  .adc (.imm 0) 1, -- source line 431
  .add (.reg 0) 9, -- source line 432
  .adc (.reg 1) 4, -- source line 433
  .adc (.imm 0) 5, -- source line 434
  .mov (.reg 6) 0, -- source line 436
  .mov (.reg 6) 11, -- source line 437
  .shl 32 6, -- source line 438
  .mul (.imm 18446744069414584321), -- source line 439
  .shr 32 11, -- source line 440
  .add (.reg 6) 7, -- source line 441
  .adc (.reg 11) 8, -- source line 442
  .adc (.reg 0) 9, -- source line 443
  .adc (.reg 1) 4, -- source line 444
  .adc (.imm 0) 5, -- source line 445
  .clear 6, -- source line 446
  .mov (.reg 22) 10, -- source line 448
  .mov (.reg 15) 0, -- source line 450
  .mul (.reg 10), -- source line 451
  .add (.reg 0) 7, -- source line 452
  .adc (.imm 0) 1, -- source line 453
  .mov (.reg 1) 11, -- source line 454
  .mov (.reg 16) 0, -- source line 456
  .mul (.reg 10), -- source line 457
  .add (.reg 11) 8, -- source line 458
  .adc (.imm 0) 1, -- source line 459
  .add (.reg 0) 8, -- source line 460
  .adc (.imm 0) 1, -- source line 461
  .mov (.reg 1) 11, -- source line 462
  .mov (.reg 17) 0, -- source line 464
  .mul (.reg 10), -- source line 465
  .add (.reg 11) 9, -- source line 466
  .adc (.imm 0) 1, -- source line 467
  .add (.reg 0) 9, -- source line 468
  .adc (.imm 0) 1, -- source line 469
  .mov (.reg 1) 11, -- source line 470
  .mov (.reg 18) 0, -- source line 472
  .mul (.reg 10), -- source line 473
  .add (.reg 11) 4, -- source line 474
  .adc (.imm 0) 1, -- source line 475
  .add (.reg 0) 4, -- source line 476
  .adc (.reg 1) 5, -- source line 477
  .adc (.imm 0) 6, -- source line 478
  .mov (.reg 7) 0, -- source line 480
  .mov (.reg 7) 11, -- source line 481
  .shl 32 7, -- source line 482
  .mul (.imm 18446744069414584321), -- source line 483
  .shr 32 11, -- source line 484
  .add (.reg 7) 8, -- source line 485
  .adc (.reg 11) 9, -- source line 486
  .adc (.reg 0) 4, -- source line 487
  .adc (.reg 1) 5, -- source line 488
  .adc (.imm 0) 6, -- source line 489
  .mov (.reg 8) 13, -- source line 491
  .mov (.reg 9) 7, -- source line 492
  .mov (.reg 4) 10, -- source line 493
  .mov (.reg 5) 11, -- source line 494
  .sub (.imm 18446744073709551615) 8, -- source line 496
  .sbb (.imm 4294967295) 9, -- source line 497
  .sbb (.imm 0) 4, -- source line 498
  .sbb (.imm 18446744069414584321) 5, -- source line 499
  .sbb (.imm 0) 6, -- source line 500
  .cmov (.reg 13) 8, -- source line 502
  .cmov (.reg 7) 9, -- source line 503
  .cmov (.reg 10) 4, -- source line 504
  .cmov (.reg 11) 5, -- source line 505
  .mov (.reg 8) 23, -- source line 507
  .mov (.reg 9) 24, -- source line 508
  .mov (.reg 4) 25, -- source line 509
  .mov (.reg 5) 26 -- source line 510
]

def row0 : List Instruction := [
  .mov (.reg 19) 10,
  .mov (.reg 15) 0,
  .mul (.reg 10),
  .mov (.reg 0) 4,
  .mov (.reg 1) 5,
  .mov (.reg 16) 0,
  .mul (.reg 10),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 6,
  .mov (.reg 17) 0,
  .mul (.reg 10),
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 7,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 8,
  .clear 9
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
  .adc (.reg 1) 8,
  .adc (.imm 0) 9,
  .clear 4
]

def row1 : List Instruction := [
  .mov (.reg 20) 10,
  .mov (.reg 15) 0,
  .mul (.reg 10),
  .add (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 16) 0,
  .mul (.reg 10),
  .add (.reg 11) 6,
  .adc (.imm 0) 1,
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 17) 0,
  .mul (.reg 10),
  .add (.reg 11) 7,
  .adc (.imm 0) 1,
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 11) 8,
  .adc (.imm 0) 1,
  .add (.reg 0) 8,
  .adc (.reg 1) 9,
  .adc (.imm 0) 4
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
  .adc (.reg 1) 9,
  .adc (.imm 0) 4,
  .clear 5
]

def row2 : List Instruction := [
  .mov (.reg 21) 10,
  .mov (.reg 15) 0,
  .mul (.reg 10),
  .add (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 16) 0,
  .mul (.reg 10),
  .add (.reg 11) 7,
  .adc (.imm 0) 1,
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 17) 0,
  .mul (.reg 10),
  .add (.reg 11) 8,
  .adc (.imm 0) 1,
  .add (.reg 0) 8,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 11) 9,
  .adc (.imm 0) 1,
  .add (.reg 0) 9,
  .adc (.reg 1) 4,
  .adc (.imm 0) 5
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
  .adc (.reg 1) 4,
  .adc (.imm 0) 5,
  .clear 6
]

def row3 : List Instruction := [
  .mov (.reg 22) 10,
  .mov (.reg 15) 0,
  .mul (.reg 10),
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 16) 0,
  .mul (.reg 10),
  .add (.reg 11) 8,
  .adc (.imm 0) 1,
  .add (.reg 0) 8,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 17) 0,
  .mul (.reg 10),
  .add (.reg 11) 9,
  .adc (.imm 0) 1,
  .add (.reg 0) 9,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 11) 4,
  .adc (.imm 0) 1,
  .add (.reg 0) 4,
  .adc (.reg 1) 5,
  .adc (.imm 0) 6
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
  .adc (.reg 1) 5,
  .adc (.imm 0) 6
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
  .sbb (.imm 0) 6,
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
theorem instruction_count : program.length = 162 := by rfl

set_option maxRecDepth 4096 in
theorem partition_exact : program = row0 ++ fold0 ++ row1 ++ fold1 ++ row2 ++ fold2 ++ row3 ++ fold3 ++ select ++ stores := by rfl

end Cryptopals.P256PublicMulProgram
