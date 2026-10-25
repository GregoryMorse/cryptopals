import P256PointSchedule

set_option autoImplicit false

/-! Every arithmetic call and four-word movement in the point-double body.
Pointer-only ABI administration is retained in the source inventory. -/
namespace Cryptopals.P256DoubleProgram

open P256PointSchedule

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .load .left 2, -- source lines 2193
  .call .square, -- source lines 2194
  .store .left 5, -- source lines 2195
  .load .right 0, -- source lines 2197
  .call .add, -- source lines 2198
  .store .right 4, -- source lines 2199
  .load .left 2, -- source lines 2201
  .load .right 1, -- source lines 2202
  .call .multiply, -- source lines 2203
  .call .double, -- source lines 2204
  .output .right 2, -- source lines 2207,2208,2209,2210
  .load .left 0, -- source lines 2212
  .load .right 5, -- source lines 2213
  .call .subtract, -- source lines 2214
  .load .right 4, -- source lines 2215
  .call .multiply, -- source lines 2216
  .store .left 4, -- source lines 2217
  .call .double, -- source lines 2219
  .load .left 4, -- source lines 2220
  .call .add, -- source lines 2221
  .store .right 4, -- source lines 2222
  .load .left 1, -- source lines 2224
  .call .double, -- source lines 2225
  .copy .right .left, -- source lines 2226
  .call .square, -- source lines 2227
  .store .left 3, -- source lines 2228
  .call .square, -- source lines 2229
  .call .half, -- source lines 2231,2232,2233,2234,2235,2237,2238,2239,2240,2241,2242,2244,2245,2246,2247,2248,2250,2251,2252,2253
  .store .left 1, -- source lines 2254
  .load .left 0, -- source lines 2256
  .load .right 3, -- source lines 2257
  .call .multiply, -- source lines 2258
  .store .left 3, -- source lines 2259
  .call .double, -- source lines 2260
  .store .right 6, -- source lines 2261
  .load .left 4, -- source lines 2263
  .call .square, -- source lines 2264
  .load .right 6, -- source lines 2265
  .call .subtract, -- source lines 2266
  .output .left 0, -- source lines 2270,2271,2272,2273
  .copy .left .right, -- source lines 2275
  .load .left 3, -- source lines 2276
  .call .subtract, -- source lines 2277
  .load .right 4, -- source lines 2279
  .call .multiply, -- source lines 2280
  .load .right 1, -- source lines 2282
  .call .subtract, -- source lines 2283
  .output .left 1 -- source lines 2286,2287,2288,2289
]

theorem schedule_length : program.length = 48 := rfl

end Cryptopals.P256DoubleProgram
