import P256SimdMachine

set_option autoImplicit false

/-! Every value instruction of the mixed-add conditional output tail. -/
namespace Cryptopals.P256MixedOutputProgram

open P256SimdMachine

def one : P256CarryLimb.Words := ⟨1, 18446744069414584320, 18446744073709551615, 4294967294⟩

def program : List Instruction := [
  .flag .selector 2, -- source line 1863
  .flag .zero 3, -- source line 1864
  .load 5 0 0, -- source line 1866
  .load 5 1 1, -- source line 1867
  .load 6 0 2, -- source line 1868
  .load 6 1 3, -- source line 1869
  .load 7 0 4, -- source line 1870
  .load 7 1 5, -- source line 1871
  .scalar 2 6, -- source line 1873
  .scalar 3 7, -- source line 1874
  .xor 8 8, -- source line 1876
  .equal 9 9, -- source line 1877
  .shuffle 6 6, -- source line 1879
  .shuffle 7 7, -- source line 1880
  .equal 8 6, -- source line 1882
  .equal 8 7, -- source line 1883
  .move 6 15, -- source line 1885
  .andNot 9 15, -- source line 1886
  .load 0 0 9, -- source line 1888
  .load 0 1 10, -- source line 1889
  .load 1 0 11, -- source line 1890
  .load 1 1 12, -- source line 1891
  .load 2 0 13, -- source line 1892
  .load 2 1 14, -- source line 1893
  .and 15 0, -- source line 1895
  .and 15 1, -- source line 1896
  .and 15 2, -- source line 1897
  .and 15 3, -- source line 1898
  .and 15 4, -- source line 1899
  .and 15 5, -- source line 1900
  .and 6 9, -- source line 1902
  .and 6 10, -- source line 1903
  .and 6 11, -- source line 1904
  .and 6 12, -- source line 1905
  .and 6 13, -- source line 1906
  .and 6 14, -- source line 1907
  .xor 9 0, -- source line 1909
  .xor 10 1, -- source line 1910
  .xor 11 2, -- source line 1911
  .xor 12 3, -- source line 1912
  .xor 13 4, -- source line 1913
  .xor 14 5, -- source line 1914
  .equal 9 9, -- source line 1916
  .move 7 15, -- source line 1917
  .andNot 9 15, -- source line 1918
  .load 3 0 9, -- source line 1920
  .load 3 1 10, -- source line 1921
  .load 4 0 11, -- source line 1922
  .load 4 1 12, -- source line 1923
  .constant 0 13, -- source line 1924
  .constant 1 14, -- source line 1925
  .and 15 0, -- source line 1927
  .and 15 1, -- source line 1928
  .and 15 2, -- source line 1929
  .and 15 3, -- source line 1930
  .and 15 4, -- source line 1931
  .and 15 5, -- source line 1932
  .and 7 9, -- source line 1934
  .and 7 10, -- source line 1935
  .and 7 11, -- source line 1936
  .and 7 12, -- source line 1937
  .and 7 13, -- source line 1938
  .and 7 14, -- source line 1939
  .xor 9 0, -- source line 1941
  .xor 10 1, -- source line 1942
  .xor 11 2, -- source line 1943
  .xor 12 3, -- source line 1944
  .xor 13 4, -- source line 1945
  .xor 14 5, -- source line 1946
  .store 0 0 0, -- source line 1948
  .store 1 0 1, -- source line 1949
  .store 2 1 0, -- source line 1950
  .store 3 1 1, -- source line 1951
  .store 4 2 0, -- source line 1952
  .store 5 2 1 -- source line 1953
]

theorem instruction_count : program.length = 75 := rfl

end Cryptopals.P256MixedOutputProgram
