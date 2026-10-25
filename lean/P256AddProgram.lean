import P256PointSchedule
import P256VectorCopy

set_option autoImplicit false

/-! Complete full-add body and its twelve literal MOVOU output steps. -/
namespace Cryptopals.P256AddProgram

open P256PointSchedule

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .load .left 5, -- source lines 2037
  .call .square, -- source lines 2038
  .store .left 14, -- source lines 2039
  .load .right 5, -- source lines 2040
  .call .multiply, -- source lines 2041
  .load .right 1, -- source lines 2042
  .call .multiply, -- source lines 2043
  .store .left 11, -- source lines 2044
  .load .left 2, -- source lines 2046
  .call .square, -- source lines 2047
  .store .left 13, -- source lines 2048
  .load .right 2, -- source lines 2049
  .call .multiply, -- source lines 2050
  .load .right 4, -- source lines 2051
  .call .multiply, -- source lines 2052
  .store .left 12, -- source lines 2053
  .load .right 11, -- source lines 2055
  .call .subtract, -- source lines 2056
  .store .left 16, -- source lines 2057
  .load .left 14, -- source lines 2059
  .load .right 0, -- source lines 2060
  .call .multiply, -- source lines 2061
  .store .left 9, -- source lines 2062
  .load .left 13, -- source lines 2063
  .load .right 3, -- source lines 2064
  .call .multiply, -- source lines 2065
  .store .left 10, -- source lines 2066
  .load .right 9, -- source lines 2068
  .call .subtract, -- source lines 2069
  .store .left 15, -- source lines 2070
  .load .left 16, -- source lines 2072
  .call .square, -- source lines 2073
  .store .left 18, -- source lines 2074
  .load .left 15, -- source lines 2076
  .call .square, -- source lines 2077
  .store .left 17, -- source lines 2078
  .load .right 15, -- source lines 2080
  .call .multiply, -- source lines 2081
  .store .left 19, -- source lines 2082
  .load .right 11, -- source lines 2084
  .call .multiply, -- source lines 2085
  .store .left 12, -- source lines 2086
  .load .left 2, -- source lines 2088
  .load .right 5, -- source lines 2089
  .call .multiply, -- source lines 2090
  .load .right 15, -- source lines 2091
  .call .multiply, -- source lines 2092
  .store .left 8, -- source lines 2093
  .load .left 17, -- source lines 2095
  .load .right 9, -- source lines 2096
  .call .multiply, -- source lines 2097
  .store .left 10, -- source lines 2098
  .call .double, -- source lines 2100
  .load .left 18, -- source lines 2101
  .call .subtract, -- source lines 2102
  .load .right 19, -- source lines 2104
  .call .subtract, -- source lines 2105
  .store .left 6, -- source lines 2106
  .copy .left .right, -- source lines 2108,2109,2110,2111
  .load .left 10, -- source lines 2112
  .call .subtract, -- source lines 2113
  .load .right 16, -- source lines 2115
  .call .multiply, -- source lines 2116
  .load .right 12, -- source lines 2118
  .call .subtract, -- source lines 2119
  .store .left 7 -- source lines 2120
]

def vectorProgram : List P256VectorCopy.Instruction := [
  .load 6 0 0, -- source line 2122
  .load 6 1 1, -- source line 2123
  .load 7 0 2, -- source line 2124
  .load 7 1 3, -- source line 2125
  .load 8 0 4, -- source line 2126
  .load 8 1 5, -- source line 2127
  .store 0 0 0, -- source line 2131
  .store 1 0 1, -- source line 2132
  .store 2 1 0, -- source line 2133
  .store 3 1 1, -- source line 2134
  .store 4 2 0, -- source line 2135
  .store 5 2 1 -- source line 2136
]

theorem schedule_length : program.length = 66 := rfl

theorem vector_source_exact : vectorProgram = P256VectorCopy.copyProgram := rfl

end Cryptopals.P256AddProgram
