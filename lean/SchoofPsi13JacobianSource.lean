import SchoofPsi13FastPair
import SchoofPsi13ScanData
import SchoofProjective

/-! Source-shaped Jacobian addition in the thirteenth-division quotient. -/
namespace Cryptopals.SchoofPsi13JacobianSource

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933
abbrev Coordinate := Pair (List Int)
abbrev SourcePoint := Point Coordinate

def pairMul (left right : Coordinate) : Coordinate :=
  Cryptopals.SchoofPsi13FastPair.pairMul left right

def pairAdd (left right : Coordinate) : Coordinate :=
  ⟨Cryptopals.SchoofPsi13FastPair.add left.constant right.constant,
    Cryptopals.SchoofPsi13FastPair.add left.timesY right.timesY⟩

def pairNeg (value : Coordinate) : Coordinate :=
  ⟨Cryptopals.SchoofIntBridge.normalizeFieldArray field
      (Cryptopals.SchoofIntBridge.sourceIntegerNeg field value.constant),
    Cryptopals.SchoofIntBridge.normalizeFieldArray field
      (Cryptopals.SchoofIntBridge.sourceIntegerNeg field value.timesY)⟩

def pairSub (left right : Coordinate) : Coordinate :=
  pairAdd left (pairNeg right)

def pairScale (scalar : Int) (value : Coordinate) : Coordinate :=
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

def origin : SourcePoint :=
  ⟨⟨[0, 1], []⟩, ⟨[], [1]⟩, ⟨[1], []⟩⟩

def first : SourcePoint :=
  ⟨Cryptopals.SchoofPsi13ScanData.firstX,
    Cryptopals.SchoofPsi13ScanData.firstY,
    Cryptopals.SchoofPsi13ScanData.firstZ⟩

def second : SourcePoint :=
  ⟨Cryptopals.SchoofPsi13ScanData.secondX,
    Cryptopals.SchoofPsi13ScanData.secondY,
    Cryptopals.SchoofPsi13ScanData.secondZ⟩

def total : SourcePoint :=
  ⟨Cryptopals.SchoofPsi13ScanData.totalX,
    Cryptopals.SchoofPsi13ScanData.totalY,
    Cryptopals.SchoofPsi13ScanData.totalZ⟩

def curveA : Coordinate := ⟨[-95051], []⟩

end Cryptopals.SchoofPsi13JacobianSource
