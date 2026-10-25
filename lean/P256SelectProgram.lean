import P256SelectMachine

set_option autoImplicit false

/-! Every instruction of the pinned p256Select, with its actual loop. -/
namespace Cryptopals.P256SelectProgram

open P256SelectMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def header : List Instruction := [
  .index, -- source line 597
  .tableBase, -- source line 598
  .outputBase, -- source line 599
  .xor 15 15, -- source line 601
  .equal 14 14, -- source line 602
  .sub 14 15, -- source line 603
  .low 14, -- source line 604
  .shuffle 14 14, -- source line 605
  .xor 0 0, -- source line 607
  .xor 1 1, -- source line 608
  .xor 2 2, -- source line 609
  .xor 3 3, -- source line 610
  .xor 4 4, -- source line 611
  .xor 5 5, -- source line 612
  .count 16, -- source line 613
  .move 15 13 -- source line 615
]

def body : List Instruction := [
  .move 13 12, -- source line 619
  .add 15 13, -- source line 620
  .equal 14 12, -- source line 621
  .load 0 6, -- source line 623
  .load 16 7, -- source line 624
  .load 32 8, -- source line 625
  .load 48 9, -- source line 626
  .load 64 10, -- source line 627
  .load 80 11, -- source line 628
  .advance 96, -- source line 629
  .and 12 6, -- source line 631
  .and 12 7, -- source line 632
  .and 12 8, -- source line 633
  .and 12 9, -- source line 634
  .and 12 10, -- source line 635
  .and 12 11, -- source line 636
  .xor 6 0, -- source line 638
  .xor 7 1, -- source line 639
  .xor 8 2, -- source line 640
  .xor 9 3, -- source line 641
  .xor 10 4, -- source line 642
  .xor 11 5, -- source line 643
  .decrement, -- source line 645
  .jump -- source line 646
]

def footer : List Instruction := [
  .store 0 0, -- source line 648
  .store 1 16, -- source line 649
  .store 2 32, -- source line 650
  .store 3 48, -- source line 651
  .store 4 64, -- source line 652
  .store 5 80, -- source line 653
  .ret -- source line 655
]

def select (table : Nat → Nat) (index : Nat) (state : State) : State :=
  run table index footer (loop table index body 16 (run table index header state))

theorem source_lengths : header.length = 16 ∧ body.length = 24 ∧ footer.length = 7 := by decide

theorem instruction_count : header.length + 16 * body.length + footer.length = 407 := by decide

end Cryptopals.P256SelectProgram
