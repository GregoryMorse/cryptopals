import MD4Path55Core

namespace Cryptopals.MD4Path55

def firstConditions0 : List BitCondition := [
  ⟨0, 6, true, 48, 6⟩, -- a1[6] = b0[6]
  ⟨1, 6, true, 49, 0⟩, -- d1[6] = 0
  ⟨1, 7, true, 0, 7⟩, -- d1[7] = a1[7]
  ⟨1, 10, true, 0, 10⟩, -- d1[10] = a1[10]
  ⟨2, 6, false, 49, 0⟩, -- c1[6] ≠ 0
  ⟨2, 7, false, 49, 0⟩, -- c1[7] ≠ 0
  ⟨2, 10, true, 49, 0⟩, -- c1[10] = 0
  ⟨2, 25, true, 1, 25⟩, -- c1[25] = d1[25]
  ⟨3, 6, false, 49, 0⟩, -- b1[6] ≠ 0
  ⟨3, 7, true, 49, 0⟩, -- b1[7] = 0
  ⟨3, 10, true, 49, 0⟩, -- b1[10] = 0
  ⟨3, 25, true, 49, 0⟩, -- b1[25] = 0
  ⟨4, 7, false, 49, 0⟩, -- a2[7] ≠ 0
  ⟨4, 10, false, 49, 0⟩, -- a2[10] ≠ 0
  ⟨4, 25, true, 49, 0⟩, -- a2[25] = 0
  ⟨4, 13, true, 3, 13⟩ -- a2[13] = b1[13]
]

theorem generated_first_chunk0 :
    (firstConditions0).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions1 : List BitCondition := [
  ⟨5, 13, true, 49, 0⟩, -- d2[13] = 0
  ⟨5, 25, false, 49, 0⟩, -- d2[25] ≠ 0
  ⟨5, 18, true, 4, 18⟩, -- d2[18] = a2[18]
  ⟨5, 19, true, 4, 19⟩, -- d2[19] = a2[19]
  ⟨5, 20, true, 4, 20⟩, -- d2[20] = a2[20]
  ⟨5, 21, true, 4, 21⟩, -- d2[21] = a2[21]
  ⟨6, 13, true, 49, 0⟩, -- c2[13] = 0
  ⟨6, 18, true, 49, 0⟩, -- c2[18] = 0
  ⟨6, 19, true, 49, 0⟩, -- c2[19] = 0
  ⟨6, 21, true, 49, 0⟩, -- c2[21] = 0
  ⟨6, 20, false, 49, 0⟩, -- c2[20] ≠ 0
  ⟨6, 12, true, 5, 12⟩, -- c2[12] = d2[12]
  ⟨6, 14, true, 5, 14⟩, -- c2[14] = d2[14]
  ⟨7, 12, false, 49, 0⟩, -- b2[12] ≠ 0
  ⟨7, 13, false, 49, 0⟩, -- b2[13] ≠ 0
  ⟨7, 14, true, 49, 0⟩ -- b2[14] = 0
]

theorem generated_first_chunk1 :
    (firstConditions1).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions2 : List BitCondition := [
  ⟨7, 18, true, 49, 0⟩, -- b2[18] = 0
  ⟨7, 19, true, 49, 0⟩, -- b2[19] = 0
  ⟨7, 20, true, 49, 0⟩, -- b2[20] = 0
  ⟨7, 21, true, 49, 0⟩, -- b2[21] = 0
  ⟨7, 16, true, 6, 16⟩, -- b2[16] = c2[16]
  ⟨8, 12, false, 49, 0⟩, -- a3[12] ≠ 0
  ⟨8, 13, false, 49, 0⟩, -- a3[13] ≠ 0
  ⟨8, 14, false, 49, 0⟩, -- a3[14] ≠ 0
  ⟨8, 21, false, 49, 0⟩, -- a3[21] ≠ 0
  ⟨8, 16, true, 49, 0⟩, -- a3[16] = 0
  ⟨8, 18, true, 49, 0⟩, -- a3[18] = 0
  ⟨8, 19, true, 49, 0⟩, -- a3[19] = 0
  ⟨8, 20, true, 49, 0⟩, -- a3[20] = 0
  ⟨8, 22, true, 7, 22⟩, -- a3[22] = b2[22]
  ⟨8, 25, true, 7, 25⟩, -- a3[25] = b2[25]
  ⟨9, 16, true, 49, 0⟩ -- d3[16] = 0
]

theorem generated_first_chunk2 :
    (firstConditions2).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions3 : List BitCondition := [
  ⟨9, 19, true, 49, 0⟩, -- d3[19] = 0
  ⟨9, 22, true, 49, 0⟩, -- d3[22] = 0
  ⟨9, 12, false, 49, 0⟩, -- d3[12] ≠ 0
  ⟨9, 13, false, 49, 0⟩, -- d3[13] ≠ 0
  ⟨9, 14, false, 49, 0⟩, -- d3[14] ≠ 0
  ⟨9, 20, false, 49, 0⟩, -- d3[20] ≠ 0
  ⟨9, 21, false, 49, 0⟩, -- d3[21] ≠ 0
  ⟨9, 25, false, 49, 0⟩, -- d3[25] ≠ 0
  ⟨9, 29, true, 8, 29⟩, -- d3[29] = a3[29]
  ⟨10, 19, true, 49, 0⟩, -- c3[19] = 0
  ⟨10, 20, true, 49, 0⟩, -- c3[20] = 0
  ⟨10, 21, true, 49, 0⟩, -- c3[21] = 0
  ⟨10, 22, true, 49, 0⟩, -- c3[22] = 0
  ⟨10, 25, true, 49, 0⟩, -- c3[25] = 0
  ⟨10, 16, false, 49, 0⟩, -- c3[16] ≠ 0
  ⟨10, 29, false, 49, 0⟩ -- c3[29] ≠ 0
]

theorem generated_first_chunk3 :
    (firstConditions3).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions4 : List BitCondition := [
  ⟨10, 31, true, 9, 31⟩, -- c3[31] = d3[31]
  ⟨11, 20, false, 49, 0⟩, -- b3[20] ≠ 0
  ⟨11, 21, false, 49, 0⟩, -- b3[21] ≠ 0
  ⟨11, 25, false, 49, 0⟩, -- b3[25] ≠ 0
  ⟨11, 19, true, 49, 0⟩, -- b3[19] = 0
  ⟨11, 29, true, 49, 0⟩, -- b3[29] = 0
  ⟨11, 31, true, 49, 0⟩, -- b3[31] = 0
  ⟨11, 22, true, 10, 22⟩, -- b3[22] = c3[22]
  ⟨12, 29, false, 49, 0⟩, -- a4[29] ≠ 0
  ⟨12, 22, true, 49, 0⟩, -- a4[22] = 0
  ⟨12, 25, true, 49, 0⟩, -- a4[25] = 0
  ⟨12, 31, true, 49, 0⟩, -- a4[31] = 0
  ⟨12, 26, true, 11, 26⟩, -- a4[26] = b3[26]
  ⟨12, 28, true, 11, 28⟩, -- a4[28] = b3[28]
  ⟨13, 22, true, 49, 0⟩, -- d4[22] = 0
  ⟨13, 25, true, 49, 0⟩ -- d4[25] = 0
]

theorem generated_first_chunk4 :
    (firstConditions4).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions5 : List BitCondition := [
  ⟨13, 29, true, 49, 0⟩, -- d4[29] = 0
  ⟨13, 26, false, 49, 0⟩, -- d4[26] ≠ 0
  ⟨13, 28, false, 49, 0⟩, -- d4[28] ≠ 0
  ⟨13, 31, false, 49, 0⟩, -- d4[31] ≠ 0
  ⟨14, 26, true, 49, 0⟩, -- c4[26] = 0
  ⟨14, 28, true, 49, 0⟩, -- c4[28] = 0
  ⟨14, 29, true, 49, 0⟩, -- c4[29] = 0
  ⟨14, 22, false, 49, 0⟩, -- c4[22] ≠ 0
  ⟨14, 25, false, 49, 0⟩, -- c4[25] ≠ 0
  ⟨14, 18, true, 13, 18⟩, -- c4[18] = d4[18]
  ⟨15, 25, false, 49, 0⟩, -- b4[25] ≠ 0
  ⟨15, 26, false, 49, 0⟩, -- b4[26] ≠ 0
  ⟨15, 28, false, 49, 0⟩, -- b4[28] ≠ 0
  ⟨15, 18, true, 49, 0⟩, -- b4[18] = 0
  ⟨15, 29, true, 49, 0⟩, -- b4[29] = 0
  ⟨15, 25, true, 14, 25⟩ -- b4[25] = c4[25]
]

theorem generated_first_chunk5 :
    (firstConditions5).all (holds generatedBlock) = true := by
  decide +kernel

def firstConditions6 : List BitCondition := [
  ⟨15, 31, true, 14, 31⟩ -- b4[31] = c4[31]
]

theorem generated_first_chunk6 :
    (firstConditions6).all (holds generatedBlock) = true := by
  decide +kernel

end Cryptopals.MD4Path55
