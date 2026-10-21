import MD4Path55Core

namespace Cryptopals.MD4Path55

def laterConditions0 : List BitCondition := [
  ⟨16, 18, true, 14, 18⟩, -- a5[18] = c4[18]
  ⟨16, 25, false, 49, 0⟩, -- a5[25] ≠ 0
  ⟨16, 28, false, 49, 0⟩, -- a5[28] ≠ 0
  ⟨16, 31, false, 49, 0⟩, -- a5[31] ≠ 0
  ⟨16, 26, true, 49, 0⟩, -- a5[26] = 0
  ⟨16, 19, true, 15, 19⟩, -- a5[19] = b4[19]
  ⟨16, 21, true, 15, 21⟩, -- a5[21] = b4[21]
  ⟨17, 18, true, 16, 18⟩, -- d5[18] = a5[18]
  ⟨17, 25, true, 15, 25⟩, -- d5[25] = b4[25]
  ⟨17, 26, true, 15, 26⟩, -- d5[26] = b4[26]
  ⟨17, 28, true, 15, 28⟩, -- d5[28] = b4[28]
  ⟨17, 31, true, 15, 31⟩, -- d5[31] = b4[31]
  ⟨18, 25, true, 17, 25⟩, -- c5[25] = d5[25]
  ⟨18, 26, true, 17, 26⟩, -- c5[26] = d5[26]
  ⟨18, 28, true, 17, 28⟩, -- c5[28] = d5[28]
  ⟨18, 29, true, 17, 29⟩ -- c5[29] = d5[29]
]

theorem generated_later_chunk0 :
    (laterConditions0).all (holds generatedBlock) = true := by
  decide +kernel

def laterConditions1 : List BitCondition := [
  ⟨18, 31, true, 17, 31⟩, -- c5[31] = d5[31]
  ⟨19, 28, true, 18, 28⟩, -- b5[28] = c5[28]
  ⟨19, 29, false, 49, 0⟩, -- b5[29] ≠ 0
  ⟨19, 31, true, 49, 0⟩, -- b5[31] = 0
  ⟨20, 28, false, 49, 0⟩, -- a6[28] ≠ 0
  ⟨20, 29, true, 49, 0⟩, -- a6[29] = 0
  ⟨20, 31, false, 49, 0⟩, -- a6[31] ≠ 0
  ⟨21, 28, true, 19, 28⟩, -- d6[28] = b5[28]
  ⟨22, 28, true, 21, 28⟩, -- c6[28] = d6[28]
  ⟨22, 29, false, 21, 29⟩, -- c6[29] ≠ d6[29]
  ⟨22, 31, false, 21, 31⟩, -- c6[31] ≠ d6[31]
  ⟨35, 31, false, 49, 0⟩, -- b9[31] ≠ 0
  ⟨36, 31, false, 49, 0⟩ -- a10[31] ≠ 0
]

theorem generated_later_chunk1 :
    (laterConditions1).all (holds generatedBlock) = true := by
  decide +kernel

end Cryptopals.MD4Path55
