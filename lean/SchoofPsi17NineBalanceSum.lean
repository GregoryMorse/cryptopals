import SchoofPsi17NineBalanceData

namespace Cryptopals.SchoofPsi17NineBalanceSum

open Cryptopals.SchoofPsi17NineBalanceData
open Cryptopals.SchoofPsi17NineProductsData (qSquare factorProduct)
open Cryptopals.SchoofPsi17ClassicalData (seventeenLeft seventeenRight)
open Cryptopals.SchoofIntBridge
private abbrev field : Nat := 233970423115425145524320034830162017933
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : sourceIntegerAdd field
    (sourceIntegerAdd field qSquare seventeenLeft)
    seventeenRight = shiftedFactor := by
  decide +kernel

end Cryptopals.SchoofPsi17NineBalanceSum
