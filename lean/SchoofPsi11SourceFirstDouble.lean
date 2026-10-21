import SchoofPsi11SourceFirstXX
import SchoofPsi11SourceFirstYY
import SchoofPsi11SourceFirstYYYY
import SchoofPsi11SourceFirstS
import SchoofPsi11SourceFirstZ2
import SchoofPsi11SourceFirstM
import SchoofPsi11SourceFirstMM
import SchoofPsi11SourceFirstTwoS
import SchoofPsi11SourceFirstDoubleX
import SchoofPsi11SourceFirstSX3
import SchoofPsi11SourceFirstMX
import SchoofPsi11SourceFirstEightYYYY
import SchoofPsi11SourceFirstDoubleY
import SchoofPsi11SourceFirstDoubleZ

/-! All intermediate Jacobian operations, not merely the final arrays,
    are checked against the manual quotient-ring source path. -/
namespace Cryptopals.SchoofPsi11SourceFirstDouble

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11SourceData

theorem first_double_matches_data :
    sourceDouble curveA first = ⟨firstDoubleX, firstDoubleY, firstDoubleZ⟩ := by
  simp only [sourceDouble, Id.run]
  rw [Cryptopals.SchoofPsi11SourceFirstXX.checked,
    Cryptopals.SchoofPsi11SourceFirstYY.checked,
    Cryptopals.SchoofPsi11SourceFirstYYYY.checked,
    Cryptopals.SchoofPsi11SourceFirstS.checked,
    Cryptopals.SchoofPsi11SourceFirstZ2.checked,
    Cryptopals.SchoofPsi11SourceFirstM.checked,
    Cryptopals.SchoofPsi11SourceFirstMM.checked,
    Cryptopals.SchoofPsi11SourceFirstTwoS.checked,
    Cryptopals.SchoofPsi11SourceFirstDoubleX.checked,
    Cryptopals.SchoofPsi11SourceFirstSX3.checked,
    Cryptopals.SchoofPsi11SourceFirstMX.checked,
    Cryptopals.SchoofPsi11SourceFirstEightYYYY.checked,
    Cryptopals.SchoofPsi11SourceFirstDoubleY.checked,
    Cryptopals.SchoofPsi11SourceFirstDoubleZ.checked]
  rfl

end Cryptopals.SchoofPsi11SourceFirstDouble
