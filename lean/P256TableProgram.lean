import P256TableMachine

set_option autoImplicit false

/-! Every precomputation update and store from the pinned wrapper. -/
namespace Cryptopals.P256TableProgram

open P256TableMachine

def sourceSha256 : String := "3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068"

def program : List Instruction := [
  .store 0 0, -- source line 470
  .double 1 0, -- source line 472
  .double 2 1, -- source line 473
  .double 3 2, -- source line 474
  .double 4 3, -- source line 475
  .store 1 1, -- source line 476
  .store 2 3, -- source line 477
  .store 3 7, -- source line 478
  .store 4 15, -- source line 479
  .add 1 1 0, -- source line 481
  .add 2 2 0, -- source line 482
  .add 3 3 0, -- source line 483
  .store 1 2, -- source line 484
  .store 2 4, -- source line 485
  .store 3 8, -- source line 486
  .double 1 1, -- source line 488
  .double 2 2, -- source line 489
  .store 1 5, -- source line 490
  .store 2 9, -- source line 491
  .add 3 1 0, -- source line 493
  .add 2 2 0, -- source line 494
  .store 3 6, -- source line 495
  .store 2 10, -- source line 496
  .double 1 1, -- source line 498
  .double 3 3, -- source line 499
  .store 1 11, -- source line 500
  .store 3 13, -- source line 501
  .add 1 1 0, -- source line 503
  .add 3 3 0, -- source line 504
  .store 1 12, -- source line 505
  .store 3 14 -- source line 506
]

theorem program_length : program.length = 31 := rfl

end Cryptopals.P256TableProgram
