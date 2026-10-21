import SchoofPsi7ScanCross
import SchoofProjective

/-! Source-shaped Jacobian arithmetic over integer polynomial pairs in the
    published seventh-division quotient. The candidate and target data are
    checked against these operations, rather than assumed. -/
namespace Cryptopals.SchoofPsi7JacobianSource

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofProjective
open Cryptopals.SchoofPsi7ScanData

private abbrev field : ℕ := 233970423115425145524320034830162017933
private def cubic : List ℤ := [11279326, -95051, 0, 1]

abbrev Coordinate := Pair (List ℤ)
abbrev SourcePoint := Point Coordinate

def pairMul (left right : Coordinate) : Coordinate :=
  Cryptopals.SchoofIntegerCertificate.pythonIntegerPairMul
    field Cryptopals.SchoofPsi7PowerCompute.initial 7
    Cryptopals.SchoofPsi7PowerCompute.inverseLead cubic left right

def pairAdd (left right : Coordinate) : Coordinate :=
  ⟨Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      left.constant right.constant,
    Cryptopals.SchoofIntBridge.sourceIntegerAdd field
      left.timesY right.timesY⟩

def pairNeg (value : Coordinate) : Coordinate :=
  ⟨Cryptopals.SchoofIntBridge.sourceIntegerNeg field value.constant,
    Cryptopals.SchoofIntBridge.sourceIntegerNeg field value.timesY⟩

def pairSub (left right : Coordinate) : Coordinate :=
  pairAdd left (pairNeg right)

def pairScale (scalar : ℤ) (value : Coordinate) : Coordinate :=
  pairMul ⟨[scalar], []⟩ value

def sourceDouble (a : Coordinate) (point : SourcePoint) : SourcePoint := Id.run do
  let xx := pairMul point.x point.x
  let yy := pairMul point.y point.y
  let yyyy := pairMul yy yy
  let s := pairScale 4 (pairMul point.x yy)
  let z2 := pairMul point.z point.z
  let m := pairAdd (pairScale 3 xx)
    (pairMul a (pairMul z2 z2))
  let x3 := pairSub (pairMul m m) (pairScale 2 s)
  return ⟨x3,
    pairSub (pairMul m (pairSub s x3)) (pairScale 8 yyyy),
    pairScale 2 (pairMul point.y point.z)⟩

def sourceAddDistinct (left right : SourcePoint) : SourcePoint := Id.run do
  let z1Sq := pairMul left.z left.z
  let z2Sq := pairMul right.z right.z
  let u1 := pairMul left.x z2Sq
  let u2 := pairMul right.x z1Sq
  let s1 := pairMul left.y (pairMul right.z z2Sq)
  let s2 := pairMul right.y (pairMul left.z z1Sq)
  let h := pairSub u2 u1
  let r := pairSub s2 s1
  let h2 := pairMul h h
  let h3 := pairMul h h2
  let u1h2 := pairMul u1 h2
  let x3 := pairSub (pairSub (pairMul r r) h3)
    (pairScale 2 u1h2)
  return ⟨x3,
    pairSub (pairMul r (pairSub u1h2 x3)) (pairMul s1 h3),
    pairMul (pairMul h left.z) right.z⟩

def first : SourcePoint :=
  ⟨⟨firstX, []⟩, ⟨[], firstYRatio⟩, ⟨[1], []⟩⟩

def second : SourcePoint :=
  ⟨⟨secondX, []⟩, ⟨[], secondYRatio⟩, ⟨[1], []⟩⟩

def origin : SourcePoint :=
  ⟨⟨[0, 1], []⟩, ⟨[], [1]⟩, ⟨[1], []⟩⟩

def curveA : Coordinate := ⟨[-95051], []⟩

theorem double_xx : pairMul first.x first.x = doubleXX := by
  apply Pair.ext <;> decide +kernel

theorem double_yy : pairMul first.y first.y = doubleYY := by
  apply Pair.ext <;> decide +kernel

theorem double_yyyy : pairMul doubleYY doubleYY = doubleYYYY := by
  apply Pair.ext <;> decide +kernel

theorem double_s : pairScale 4 (pairMul first.x doubleYY) = doubleS := by
  apply Pair.ext <;> decide +kernel

theorem double_z2 : pairMul first.z first.z = doubleZ2 := by
  apply Pair.ext <;> decide +kernel

theorem double_m :
    pairAdd (pairScale 3 doubleXX)
      (pairMul curveA (pairMul doubleZ2 doubleZ2)) = doubleM := by
  apply Pair.ext <;> decide +kernel

theorem double_mm : pairMul doubleM doubleM = doubleMM := by
  apply Pair.ext <;> decide +kernel

theorem double_two_s : pairScale 2 doubleS = doubleTwoS := by
  apply Pair.ext <;> decide +kernel

theorem double_x : pairSub doubleMM doubleTwoS = doubleX := by
  apply Pair.ext <;> decide +kernel

theorem double_sx3 : pairSub doubleS doubleX = doubleSX3 := by
  apply Pair.ext <;> decide +kernel

theorem double_mx : pairMul doubleM doubleSX3 = doubleMX := by
  apply Pair.ext <;> decide +kernel

theorem double_eight_yyyy : pairScale 8 doubleYYYY = doubleEightYYYY := by
  apply Pair.ext <;> decide +kernel

theorem double_y : pairSub doubleMX doubleEightYYYY = doubleY := by
  apply Pair.ext <;> decide +kernel

theorem double_z : pairScale 2 (pairMul first.y first.z) = doubleZ := by
  apply Pair.ext <;> decide +kernel

theorem first_double_matches_data :
    sourceDouble curveA first = ⟨doubleX, doubleY, doubleZ⟩ := by
  simp only [sourceDouble, Id.run]
  rw [double_xx, double_yy, double_yyyy, double_s, double_z2,
    double_m, double_mm, double_two_s, double_x, double_sx3,
    double_mx, double_eight_yyyy, double_y]
  change (⟨doubleX, doubleY, pairScale 2 (pairMul first.y first.z)⟩ :
    SourcePoint) = ⟨doubleX, doubleY, doubleZ⟩
  rw [double_z]

theorem first_double_z_matches_data :
    (sourceDouble curveA first).z = doubleZ := by
  apply Pair.ext <;> decide +kernel

def doubled : SourcePoint := ⟨doubleX, doubleY, doubleZ⟩

theorem fourfold_xx : pairMul doubled.x doubled.x = fourfoldXX := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_yy : pairMul doubled.y doubled.y = fourfoldYY := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_yyyy : pairMul fourfoldYY fourfoldYY = fourfoldYYYY := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_s :
    pairScale 4 (pairMul doubled.x fourfoldYY) = fourfoldS := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_z2 : pairMul doubled.z doubled.z = fourfoldZ2 := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_m :
    pairAdd (pairScale 3 fourfoldXX)
      (pairMul curveA (pairMul fourfoldZ2 fourfoldZ2)) = fourfoldM := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_mm : pairMul fourfoldM fourfoldM = fourfoldMM := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_two_s : pairScale 2 fourfoldS = fourfoldTwoS := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_x : pairSub fourfoldMM fourfoldTwoS = candidateX := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_sx3 : pairSub fourfoldS candidateX = fourfoldSX3 := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_mx : pairMul fourfoldM fourfoldSX3 = fourfoldMX := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_eight_yyyy :
    pairScale 8 fourfoldYYYY = fourfoldEightYYYY := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_y : pairSub fourfoldMX fourfoldEightYYYY = candidateY := by
  apply Pair.ext <;> decide +kernel

theorem fourfold_z :
    pairScale 2 (pairMul doubled.y doubled.z) = candidateZ := by
  apply Pair.ext <;> decide +kernel

theorem second_double_matches_data :
    sourceDouble curveA doubled = ⟨candidateX, candidateY, candidateZ⟩ := by
  simp only [sourceDouble, Id.run]
  rw [fourfold_xx, fourfold_yy, fourfold_yyyy, fourfold_s, fourfold_z2,
    fourfold_m, fourfold_mm, fourfold_two_s, fourfold_x, fourfold_sx3,
    fourfold_mx, fourfold_eight_yyyy, fourfold_y]
  change (⟨candidateX, candidateY,
    pairScale 2 (pairMul doubled.y doubled.z)⟩ : SourcePoint) =
      ⟨candidateX, candidateY, candidateZ⟩
  rw [fourfold_z]

theorem add_z1sq : pairMul second.z second.z = addZ1Sq := by
  apply Pair.ext <;> decide +kernel

theorem add_z2sq : pairMul origin.z origin.z = addZ2Sq := by
  apply Pair.ext <;> decide +kernel

theorem add_u1 : pairMul second.x addZ2Sq = addU1 := by
  apply Pair.ext <;> decide +kernel

theorem add_u2 : pairMul origin.x addZ1Sq = addU2 := by
  apply Pair.ext <;> decide +kernel

theorem add_s1 :
    pairMul second.y (pairMul origin.z addZ2Sq) = addS1 := by
  apply Pair.ext <;> decide +kernel

theorem add_s2 :
    pairMul origin.y (pairMul second.z addZ1Sq) = addS2 := by
  apply Pair.ext <;> decide +kernel

theorem add_h : pairSub addU2 addU1 = addH := by
  apply Pair.ext <;> decide +kernel

theorem add_r : pairSub addS2 addS1 = addR := by
  apply Pair.ext <;> decide +kernel

theorem add_h2 : pairMul addH addH = addH2 := by
  apply Pair.ext <;> decide +kernel

theorem add_h3 : pairMul addH addH2 = addH3 := by
  apply Pair.ext <;> decide +kernel

theorem add_u1h2 : pairMul addU1 addH2 = addU1H2 := by
  apply Pair.ext <;> decide +kernel

theorem add_rr : pairMul addR addR = addRR := by
  apply Pair.ext <;> decide +kernel

theorem add_rrh3 : pairSub addRR addH3 = addRRH3 := by
  apply Pair.ext <;> decide +kernel

theorem add_two_u1h2 : pairScale 2 addU1H2 = addTwoU1H2 := by
  apply Pair.ext <;> decide +kernel

theorem add_x : pairSub addRRH3 addTwoU1H2 = targetX := by
  apply Pair.ext <;> decide +kernel

theorem add_u1h2x3 : pairSub addU1H2 targetX = addU1H2X3 := by
  apply Pair.ext <;> decide +kernel

theorem add_ry : pairMul addR addU1H2X3 = addRY := by
  apply Pair.ext <;> decide +kernel

theorem add_s1h3 : pairMul addS1 addH3 = addS1H3 := by
  apply Pair.ext <;> decide +kernel

theorem add_y : pairSub addRY addS1H3 = targetY := by
  apply Pair.ext <;> decide +kernel

theorem add_z :
    pairMul (pairMul addH second.z) origin.z = targetZ := by
  apply Pair.ext <;> decide +kernel

theorem source_add_matches_data :
    sourceAddDistinct second origin = ⟨targetX, targetY, targetZ⟩ := by
  simp only [sourceAddDistinct, Id.run]
  rw [add_z1sq, add_z2sq, add_u1, add_u2, add_s1, add_s2,
    add_h, add_r, add_h2, add_h3, add_u1h2, add_rr,
    add_rrh3, add_two_u1h2, add_x, add_u1h2x3, add_ry,
    add_s1h3, add_y]
  change (⟨targetX, targetY,
    pairMul (pairMul addH second.z) origin.z⟩ : SourcePoint) =
      ⟨targetX, targetY, targetZ⟩
  rw [add_z]

end Cryptopals.SchoofPsi7JacobianSource
