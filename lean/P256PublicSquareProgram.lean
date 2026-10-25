import WordRegisterMachine

set_option autoImplicit false

/-! Complete generated square-program arithmetic, retaining every source
instruction. Self-XOR is the proved clear operation. Virtual slots 15..18
and 19..22 denote input/output words; no native pointer/ABI claim is made.
Regeneration: python scripts/generate_p256_square_lean.py. -/
namespace Cryptopals.P256PublicSquareProgram

open WordRegisterMachine

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .mov (.reg 15) 10, -- source line 164
  .mov (.reg 16) 0, -- source line 166
  .mul (.reg 10), -- source line 167
  .mov (.reg 0) 5, -- source line 168
  .mov (.reg 1) 6, -- source line 169
  .mov (.reg 17) 0, -- source line 171
  .mul (.reg 10), -- source line 172
  .add (.reg 0) 6, -- source line 173
  .adc (.imm 0) 1, -- source line 174
  .mov (.reg 1) 7, -- source line 175
  .mov (.reg 18) 0, -- source line 177
  .mul (.reg 10), -- source line 178
  .add (.reg 0) 7, -- source line 179
  .adc (.imm 0) 1, -- source line 180
  .mov (.reg 1) 8, -- source line 181
  .mov (.reg 16) 10, -- source line 183
  .mov (.reg 17) 0, -- source line 185
  .mul (.reg 10), -- source line 186
  .add (.reg 0) 7, -- source line 187
  .adc (.imm 0) 1, -- source line 188
  .mov (.reg 1) 11, -- source line 189
  .mov (.reg 18) 0, -- source line 191
  .mul (.reg 10), -- source line 192
  .add (.reg 11) 8, -- source line 193
  .adc (.imm 0) 1, -- source line 194
  .add (.reg 0) 8, -- source line 195
  .adc (.imm 0) 1, -- source line 196
  .mov (.reg 1) 9, -- source line 197
  .mov (.reg 17) 10, -- source line 199
  .mov (.reg 18) 0, -- source line 201
  .mul (.reg 10), -- source line 202
  .add (.reg 0) 9, -- source line 203
  .adc (.imm 0) 1, -- source line 204
  .mov (.reg 1) 3, -- source line 205
  .clear 11, -- source line 206
  .add (.reg 5) 5, -- source line 208
  .adc (.reg 6) 6, -- source line 209
  .adc (.reg 7) 7, -- source line 210
  .adc (.reg 8) 8, -- source line 211
  .adc (.reg 9) 9, -- source line 212
  .adc (.reg 3) 3, -- source line 213
  .adc (.imm 0) 11, -- source line 214
  .mov (.reg 15) 0, -- source line 216
  .mul (.reg 0), -- source line 217
  .mov (.reg 0) 4, -- source line 218
  .mov (.reg 1) 10, -- source line 219
  .mov (.reg 16) 0, -- source line 221
  .mul (.reg 0), -- source line 222
  .add (.reg 10) 5, -- source line 223
  .adc (.reg 0) 6, -- source line 224
  .adc (.imm 0) 1, -- source line 225
  .mov (.reg 1) 10, -- source line 226
  .mov (.reg 17) 0, -- source line 228
  .mul (.reg 0), -- source line 229
  .add (.reg 10) 7, -- source line 230
  .adc (.reg 0) 8, -- source line 231
  .adc (.imm 0) 1, -- source line 232
  .mov (.reg 1) 10, -- source line 233
  .mov (.reg 18) 0, -- source line 235
  .mul (.reg 0), -- source line 236
  .add (.reg 10) 9, -- source line 237
  .adc (.reg 0) 3, -- source line 238
  .adc (.reg 1) 11, -- source line 239
  .mov (.reg 11) 13, -- source line 240
  .mov (.reg 4) 0, -- source line 242
  .mov (.reg 4) 11, -- source line 243
  .shl 32 4, -- source line 244
  .mul (.imm 18446744069414584321), -- source line 245
  .shr 32 11, -- source line 246
  .add (.reg 4) 5, -- source line 247
  .adc (.reg 11) 6, -- source line 248
  .adc (.reg 0) 7, -- source line 249
  .adc (.imm 0) 1, -- source line 250
  .mov (.reg 1) 4, -- source line 251
  .mov (.reg 5) 0, -- source line 253
  .mov (.reg 5) 11, -- source line 254
  .shl 32 5, -- source line 255
  .mul (.imm 18446744069414584321), -- source line 256
  .shr 32 11, -- source line 257
  .add (.reg 5) 6, -- source line 258
  .adc (.reg 11) 7, -- source line 259
  .adc (.reg 0) 4, -- source line 260
  .adc (.imm 0) 1, -- source line 261
  .mov (.reg 1) 5, -- source line 262
  .mov (.reg 6) 0, -- source line 264
  .mov (.reg 6) 11, -- source line 265
  .shl 32 6, -- source line 266
  .mul (.imm 18446744069414584321), -- source line 267
  .shr 32 11, -- source line 268
  .add (.reg 6) 7, -- source line 269
  .adc (.reg 11) 4, -- source line 270
  .adc (.reg 0) 5, -- source line 271
  .adc (.imm 0) 1, -- source line 272
  .mov (.reg 1) 6, -- source line 273
  .clear 10, -- source line 275
  .mov (.reg 7) 0, -- source line 276
  .mov (.reg 7) 11, -- source line 277
  .shl 32 7, -- source line 278
  .mul (.imm 18446744069414584321), -- source line 279
  .shr 32 11, -- source line 280
  .add (.reg 7) 4, -- source line 281
  .adc (.reg 11) 5, -- source line 282
  .adc (.reg 0) 6, -- source line 283
  .adc (.imm 0) 1, -- source line 284
  .mov (.reg 1) 7, -- source line 285
  .adc (.reg 8) 4, -- source line 287
  .adc (.reg 9) 5, -- source line 288
  .adc (.reg 3) 6, -- source line 289
  .adc (.reg 13) 7, -- source line 290
  .adc (.imm 0) 10, -- source line 291
  .mov (.reg 4) 8, -- source line 293
  .mov (.reg 5) 9, -- source line 294
  .mov (.reg 6) 3, -- source line 295
  .mov (.reg 7) 11, -- source line 296
  .sub (.imm 18446744073709551615) 4, -- source line 298
  .sbb (.imm 4294967295) 5, -- source line 299
  .sbb (.imm 0) 6, -- source line 300
  .sbb (.imm 18446744069414584321) 7, -- source line 301
  .sbb (.imm 0) 10, -- source line 302
  .cmov (.reg 8) 4, -- source line 304
  .cmov (.reg 9) 5, -- source line 305
  .cmov (.reg 3) 6, -- source line 306
  .cmov (.reg 11) 7, -- source line 307
  .mov (.reg 4) 19, -- source line 309
  .mov (.reg 5) 20, -- source line 310
  .mov (.reg 6) 21, -- source line 311
  .mov (.reg 7) 22 -- source line 312
]

def cross0 : List Instruction := [
  .mov (.reg 15) 10,
  .mov (.reg 16) 0,
  .mul (.reg 10),
  .mov (.reg 0) 5,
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
  .mov (.reg 1) 8
]

def cross1 : List Instruction := [
  .mov (.reg 16) 10,
  .mov (.reg 17) 0,
  .mul (.reg 10),
  .add (.reg 0) 7,
  .adc (.imm 0) 1,
  .mov (.reg 1) 11,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 11) 8,
  .adc (.imm 0) 1,
  .add (.reg 0) 8,
  .adc (.imm 0) 1,
  .mov (.reg 1) 9
]

def cross2 : List Instruction := [
  .mov (.reg 17) 10,
  .mov (.reg 18) 0,
  .mul (.reg 10),
  .add (.reg 0) 9,
  .adc (.imm 0) 1,
  .mov (.reg 1) 3
]

def double : List Instruction := [
  .clear 11,
  .add (.reg 5) 5,
  .adc (.reg 6) 6,
  .adc (.reg 7) 7,
  .adc (.reg 8) 8,
  .adc (.reg 9) 9,
  .adc (.reg 3) 3,
  .adc (.imm 0) 11
]

def diagonal0 : List Instruction := [
  .mov (.reg 15) 0,
  .mul (.reg 0),
  .mov (.reg 0) 4,
  .mov (.reg 1) 10
]

def diagonal1 : List Instruction := [
  .mov (.reg 16) 0,
  .mul (.reg 0),
  .add (.reg 10) 5,
  .adc (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 10
]

def diagonal2 : List Instruction := [
  .mov (.reg 17) 0,
  .mul (.reg 0),
  .add (.reg 10) 7,
  .adc (.reg 0) 8,
  .adc (.imm 0) 1,
  .mov (.reg 1) 10
]

def diagonal3 : List Instruction := [
  .mov (.reg 18) 0,
  .mul (.reg 0),
  .add (.reg 10) 9,
  .adc (.reg 0) 3,
  .adc (.reg 1) 11,
  .mov (.reg 11) 13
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
  .adc (.imm 0) 1,
  .mov (.reg 1) 4
]

def fold1 : List Instruction := [
  .mov (.reg 5) 0,
  .mov (.reg 5) 11,
  .shl 32 5,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 5) 6,
  .adc (.reg 11) 7,
  .adc (.reg 0) 4,
  .adc (.imm 0) 1,
  .mov (.reg 1) 5
]

def fold2 : List Instruction := [
  .mov (.reg 6) 0,
  .mov (.reg 6) 11,
  .shl 32 6,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 6) 7,
  .adc (.reg 11) 4,
  .adc (.reg 0) 5,
  .adc (.imm 0) 1,
  .mov (.reg 1) 6
]

def clearCarry : List Instruction := [
  .clear 10
]

def fold3 : List Instruction := [
  .mov (.reg 7) 0,
  .mov (.reg 7) 11,
  .shl 32 7,
  .mul (.imm 18446744069414584321),
  .shr 32 11,
  .add (.reg 7) 4,
  .adc (.reg 11) 5,
  .adc (.reg 0) 6,
  .adc (.imm 0) 1,
  .mov (.reg 1) 7
]

def finish : List Instruction := [
  .adc (.reg 8) 4,
  .adc (.reg 9) 5,
  .adc (.reg 3) 6,
  .adc (.reg 13) 7,
  .adc (.imm 0) 10,
  .mov (.reg 4) 8,
  .mov (.reg 5) 9,
  .mov (.reg 6) 3,
  .mov (.reg 7) 11,
  .sub (.imm 18446744073709551615) 4,
  .sbb (.imm 4294967295) 5,
  .sbb (.imm 0) 6,
  .sbb (.imm 18446744069414584321) 7,
  .sbb (.imm 0) 10,
  .cmov (.reg 8) 4,
  .cmov (.reg 9) 5,
  .cmov (.reg 3) 6,
  .cmov (.reg 11) 7
]

def stores : List Instruction := [
  .mov (.reg 4) 19,
  .mov (.reg 5) 20,
  .mov (.reg 6) 21,
  .mov (.reg 7) 22
]

set_option maxRecDepth 4096 in
theorem instruction_count : program.length = 127 := by rfl

set_option maxRecDepth 4096 in
theorem partition_exact : program = cross0 ++ cross1 ++ cross2 ++ double ++ diagonal0 ++ diagonal1 ++ diagonal2 ++ diagonal3 ++ fold0 ++ fold1 ++ fold2 ++ clearCarry ++ fold3 ++ finish ++ stores := by rfl

end Cryptopals.P256PublicSquareProgram
