import SchoofPsi11ScanData

namespace Cryptopals.SchoofPsi11ScanEqual
open Cryptopals.SchoofPsi11ScanData

theorem projective_cross_products :
    xLeft = xRight ∧ yLeft = yRight := by
  constructor <;> apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide

end Cryptopals.SchoofPsi11ScanEqual
