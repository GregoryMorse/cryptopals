import P256MoveMachine

set_option autoImplicit false

/-! Every instruction of the actual standalone control. -/
namespace Cryptopals.P256MoveProgram

open P256MoveMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .pointer, -- source line 74
  .pointer, -- source line 75
  .pointer, -- source line 76
  .condition 12, -- source line 77
  .xor 13 13, -- source line 79
  .shuffle 12 12, -- source line 80
  .equal 13 12, -- source line 81
  .move 12 0, -- source line 83
  .andNotLeft 0 0, -- source line 84
  .move 12 1, -- source line 85
  .andNotLeft 16 1, -- source line 86
  .move 12 2, -- source line 87
  .andNotLeft 32 2, -- source line 88
  .move 12 3, -- source line 89
  .andNotLeft 48 3, -- source line 90
  .move 12 4, -- source line 91
  .andNotLeft 64 4, -- source line 92
  .move 12 5, -- source line 93
  .andNotLeft 80 5, -- source line 94
  .loadRight 0 6, -- source line 96
  .loadRight 16 7, -- source line 97
  .loadRight 32 8, -- source line 98
  .loadRight 48 9, -- source line 99
  .loadRight 64 10, -- source line 100
  .loadRight 80 11, -- source line 101
  .and 12 6, -- source line 103
  .and 12 7, -- source line 104
  .and 12 8, -- source line 105
  .and 12 9, -- source line 106
  .and 12 10, -- source line 107
  .and 12 11, -- source line 108
  .xor 6 0, -- source line 110
  .xor 7 1, -- source line 111
  .xor 8 2, -- source line 112
  .xor 9 3, -- source line 113
  .xor 10 4, -- source line 114
  .xor 11 5, -- source line 115
  .store 0 0, -- source line 117
  .store 1 16, -- source line 118
  .store 2 32, -- source line 119
  .store 3 48, -- source line 120
  .store 4 64, -- source line 121
  .store 5 80, -- source line 122
  .ret -- source line 124
]

theorem instruction_count : program.length = 44 := rfl

end Cryptopals.P256MoveProgram
