import SchoofPsi11SourceTwoXX
import SchoofPsi11SourceTwoYY
import SchoofPsi11SourceTwoYYYY
import SchoofPsi11SourceTwoS
import SchoofPsi11SourceTwoZ2
import SchoofPsi11SourceTwoM
import SchoofPsi11SourceTwoMM
import SchoofPsi11SourceTwoTwoS
import SchoofPsi11SourceTwoDoubleX
import SchoofPsi11SourceTwoSX3
import SchoofPsi11SourceTwoMX
import SchoofPsi11SourceTwoEightYYYY
import SchoofPsi11SourceTwoDoubleY
import SchoofPsi11SourceTwoDoubleZ

namespace Cryptopals.SchoofPsi11SourceTwoDouble

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceData

theorem two_double_matches_data :
    sourceDouble curveA two = ⟨twoDoubleX, twoDoubleY, twoDoubleZ⟩ := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi11SourceTwoXX.checked,
    Cryptopals.SchoofPsi11SourceTwoYY.checked,
    Cryptopals.SchoofPsi11SourceTwoYYYY.checked,
    Cryptopals.SchoofPsi11SourceTwoS.checked,
    Cryptopals.SchoofPsi11SourceTwoZ2.checked,
    Cryptopals.SchoofPsi11SourceTwoM.checked,
    Cryptopals.SchoofPsi11SourceTwoMM.checked,
    Cryptopals.SchoofPsi11SourceTwoTwoS.checked,
    Cryptopals.SchoofPsi11SourceTwoDoubleX.checked,
    Cryptopals.SchoofPsi11SourceTwoSX3.checked,
    Cryptopals.SchoofPsi11SourceTwoMX.checked,
    Cryptopals.SchoofPsi11SourceTwoEightYYYY.checked,
    Cryptopals.SchoofPsi11SourceTwoDoubleY.checked,
    Cryptopals.SchoofPsi11SourceTwoDoubleZ.checked]
  rfl

theorem matches_four : sourceDouble curveA two = four := by
  rw [two_double_matches_data]
  rfl

end Cryptopals.SchoofPsi11SourceTwoDouble
