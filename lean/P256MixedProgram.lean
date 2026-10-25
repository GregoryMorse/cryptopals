import P256MixedSchedule

set_option autoImplicit false

/-! Every arithmetic/dataflow step of the original mixed-add body. -/
namespace Cryptopals.P256MixedProgram

open P256PointSchedule

def sourceSha256 : String := "98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba"

def program : List Instruction := [
  .load .left 2, -- source lines 1794
  .call .square, -- source lines 1795
  .store .left 9, -- source lines 1796
  .load .right 3, -- source lines 1798
  .call .multiply, -- source lines 1799
  .load .right 0, -- source lines 1801
  .call .subtract, -- source lines 1802
  .store .left 10, -- source lines 1803
  .load .right 2, -- source lines 1805
  .call .multiply, -- source lines 1806
  .store .left 7, -- source lines 1807
  .load .left 9, -- source lines 1809
  .call .multiply, -- source lines 1810
  .load .right 4, -- source lines 1812
  .call .multiply, -- source lines 1813
  .store .left 8, -- source lines 1814
  .load .right 1, -- source lines 1816
  .call .subtract, -- source lines 1817
  .store .left 11, -- source lines 1818
  .call .square, -- source lines 1820
  .store .left 13, -- source lines 1821
  .load .left 10, -- source lines 1823
  .call .square, -- source lines 1824
  .store .left 12, -- source lines 1825
  .load .right 10, -- source lines 1827
  .call .multiply, -- source lines 1828
  .store .left 14, -- source lines 1829
  .load .right 1, -- source lines 1831
  .call .multiply, -- source lines 1832
  .store .left 8, -- source lines 1833
  .load .left 0, -- source lines 1835
  .load .right 12, -- source lines 1836
  .call .multiply, -- source lines 1837
  .store .left 10, -- source lines 1838
  .call .double, -- source lines 1840
  .load .left 13, -- source lines 1841
  .call .subtract, -- source lines 1842
  .load .right 14, -- source lines 1844
  .call .subtract, -- source lines 1845
  .store .left 5, -- source lines 1846
  .copy .left .right, -- source lines 1848,1849,1850,1851
  .load .left 10, -- source lines 1852
  .call .subtract, -- source lines 1853
  .load .right 11, -- source lines 1855
  .call .multiply, -- source lines 1856
  .load .right 8, -- source lines 1858
  .call .subtract, -- source lines 1859
  .store .left 6 -- source lines 1860
]

theorem schedule_length : program.length = 48 := rfl

end Cryptopals.P256MixedProgram
