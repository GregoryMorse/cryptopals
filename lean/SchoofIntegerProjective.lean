import SchoofIntegerZeroCache
import SchoofProjectiveScale

/-! The integer-pair arithmetic interface and the hosts' reached-branch
Jacobian operations. `none` means a component split was requested. Every
successful operation refines the actual field operation at a compatible
curve point; the implementation does not need to check unused branches. -/
namespace Cryptopals.SchoofIntegerProjective

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest

structure Arithmetic (R : Type*) where
  zero : R
  one : R
  add : R → R → R
  neg : R → R
  mul : R → R → R
  scale : R → Nat → R
  isZero : R → Option Bool

def Arithmetic.sub {R : Type*} (ops : Arithmetic R) (left right : R) : R :=
  ops.add left (ops.neg right)

structure Laws {R K : Type*} [Field K]
    (ops : Arithmetic R) (denote : R → K) : Prop where
  zero : denote ops.zero = 0
  one : denote ops.one = 1
  add : ∀ left right, denote (ops.add left right) = denote left + denote right
  neg : ∀ value, denote (ops.neg value) = -denote value
  mul : ∀ left right, denote (ops.mul left right) = denote left * denote right
  scale : ∀ value n, denote (ops.scale value n) = (n : K) * denote value
  isZero : ∀ value result, ops.isZero value = some result →
    (denote value = 0 ↔ result = true)

def mapPoint {R K : Type*} (denote : R → K)
    (point : SchoofProjective.Point R) : SchoofProjective.Point K :=
  ⟨denote point.x, denote point.y, denote point.z⟩

def infinity {R : Type*} (ops : Arithmetic R) : SchoofProjective.Point R :=
  ⟨ops.zero, ops.one, ops.zero⟩

def doubleFormula {R : Type*} (ops : Arithmetic R) (a : R)
    (point : SchoofProjective.Point R) : SchoofProjective.Point R :=
  let xx := ops.mul point.x point.x
  let yy := ops.mul point.y point.y
  let yyyy := ops.mul yy yy
  let s := ops.scale (ops.mul point.x yy) 4
  let z2 := ops.mul point.z point.z
  let m := ops.add (ops.scale xx 3) (ops.mul a (ops.mul z2 z2))
  let x3 := ops.sub (ops.mul m m) (ops.scale s 2)
  ⟨x3, ops.sub (ops.mul m (ops.sub s x3)) (ops.scale yyyy 8),
    ops.scale (ops.mul point.y point.z) 2⟩

def crossX {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) : R :=
  ops.sub (ops.mul right.x (ops.mul left.z left.z))
    (ops.mul left.x (ops.mul right.z right.z))

def crossY {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) : R :=
  ops.sub (ops.mul right.y (ops.mul left.z (ops.mul left.z left.z)))
    (ops.mul left.y (ops.mul right.z (ops.mul right.z right.z)))

def addDistinctFormula {R : Type*} (ops : Arithmetic R)
    (left right : SchoofProjective.Point R) : SchoofProjective.Point R :=
  let h := crossX ops left right
  let r := crossY ops left right
  let h2 := ops.mul h h
  let h3 := ops.mul h h2
  let u1h2 := ops.mul (ops.mul left.x (ops.mul right.z right.z)) h2
  let x3 := ops.sub (ops.sub (ops.mul r r) h3) (ops.scale u1h2 2)
  ⟨x3, ops.sub (ops.mul r (ops.sub u1h2 x3))
      (ops.mul (ops.mul left.y (ops.mul right.z (ops.mul right.z right.z))) h3),
    ops.mul (ops.mul h left.z) right.z⟩

def doubleHost {R : Type*} (ops : Arithmetic R) (a : R)
    (point : SchoofProjective.Point R) : Option (SchoofProjective.Point R) :=
  match ops.isZero point.z with
  | none => none
  | some true => some (infinity ops)
  | some false =>
    match ops.isZero point.y with
    | none => none
    | some true => some (infinity ops)
    | some false => some (doubleFormula ops a point)

def addHost {R : Type*} (ops : Arithmetic R) (a : R)
    (left right : SchoofProjective.Point R) : Option (SchoofProjective.Point R) :=
  match ops.isZero left.z with
  | none => none
  | some true => some right
  | some false =>
    match ops.isZero right.z with
    | none => none
    | some true => some left
    | some false =>
      match ops.isZero (crossX ops left right) with
      | none => none
      | some false => some (addDistinctFormula ops left right)
      | some true =>
        match ops.isZero (crossY ops left right) with
        | none => none
        | some true => doubleHost ops a left
        | some false => some (infinity ops)

variable {R K : Type*} [Field K]

theorem sub_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (left right : R) :
    denote (ops.sub left right) = denote left - denote right := by
  rw [Arithmetic.sub, laws.add, laws.neg, sub_eq_add_neg]

theorem infinity_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) :
    mapPoint denote (infinity ops) = SchoofProjective.infinity := by
  apply SchoofProjective.Point.ext <;> simp [mapPoint, infinity,
    SchoofProjective.infinity, laws.zero, laws.one]

theorem doubleFormula_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (a : R) (point : SchoofProjective.Point R) :
    mapPoint denote (doubleFormula ops a point) =
      SchoofProjective.double (denote a) (mapPoint denote point) := by
  apply SchoofProjective.Point.ext <;>
    simp only [doubleFormula, mapPoint, Arithmetic.sub, laws.add, laws.neg,
      laws.mul, laws.scale, SchoofProjective.double] <;> ring

theorem crossX_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (left right : SchoofProjective.Point R) :
    denote (crossX ops left right) =
      SchoofProjective.crossX (mapPoint denote left) (mapPoint denote right) := by
  simp only [crossX, Arithmetic.sub, laws.add, laws.neg, laws.mul,
    SchoofProjective.crossX, mapPoint]
  ring

theorem crossY_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (left right : SchoofProjective.Point R) :
    denote (crossY ops left right) =
      SchoofProjective.crossY (mapPoint denote left) (mapPoint denote right) := by
  simp only [crossY, Arithmetic.sub, laws.add, laws.neg, laws.mul,
    SchoofProjective.crossY, mapPoint]
  ring

theorem addDistinctFormula_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (left right : SchoofProjective.Point R) :
    mapPoint denote (addDistinctFormula ops left right) =
      SchoofProjective.addDistinct (mapPoint denote left) (mapPoint denote right) := by
  apply SchoofProjective.Point.ext <;>
    simp only [addDistinctFormula, mapPoint, Arithmetic.sub, laws.add,
      laws.neg, laws.mul, laws.scale, crossX_meaning ops denote laws,
      crossY_meaning ops denote laws, SchoofProjective.addDistinct,
      SchoofProjective.crossX, SchoofProjective.crossY] <;> ring

variable [DecidableEq K]

theorem doubleHost_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (a : R) (point result : SchoofProjective.Point R)
    (returned : doubleHost ops a point = some result) :
    mapPoint denote result =
      SchoofProjective.doubleHost (denote a) (mapPoint denote point) := by
  cases zCheck : ops.isZero point.z with
  | none => simp [doubleHost, zCheck] at returned
  | some flag =>
    have zMeaning := laws.isZero point.z flag zCheck
    cases flag with
    | true =>
      have zZero : denote point.z = 0 := zMeaning.mpr rfl
      have resultEq : result = infinity ops := by
        simpa [doubleHost, zCheck] using returned.symm
      rw [resultEq, infinity_meaning ops denote laws]
      simp [SchoofProjective.doubleHost, mapPoint, zZero]
    | false =>
      have zNonzero : denote point.z ≠ 0 := by simpa using zMeaning
      cases yCheck : ops.isZero point.y with
      | none => simp [doubleHost, zCheck, yCheck] at returned
      | some flag =>
        have yMeaning := laws.isZero point.y flag yCheck
        cases flag with
        | true =>
          have yZero : denote point.y = 0 := yMeaning.mpr rfl
          have resultEq : result = infinity ops := by
            simpa [doubleHost, zCheck, yCheck] using returned.symm
          rw [resultEq, infinity_meaning ops denote laws]
          simp [SchoofProjective.doubleHost, mapPoint, yZero]
        | false =>
          have yNonzero : denote point.y ≠ 0 := by simpa using yMeaning
          have resultEq : result = doubleFormula ops a point := by
            simpa [doubleHost, zCheck, yCheck] using returned.symm
          rw [resultEq, doubleFormula_meaning ops denote laws]
          simp [SchoofProjective.doubleHost, mapPoint, zNonzero, yNonzero]

theorem addHost_meaning (ops : Arithmetic R) (denote : R → K)
    (laws : Laws ops denote) (a : R) (left right result : SchoofProjective.Point R)
    (returned : addHost ops a left right = some result) :
    mapPoint denote result =
      SchoofProjective.addHost (denote a) (mapPoint denote left) (mapPoint denote right) := by
  cases leftCheck : ops.isZero left.z with
  | none => simp [addHost, leftCheck] at returned
  | some flag =>
    have leftMeaning := laws.isZero left.z flag leftCheck
    cases flag with
    | true =>
      have leftZero : denote left.z = 0 := leftMeaning.mpr rfl
      have resultEq : result = right := by
        simpa [addHost, leftCheck] using returned.symm
      simp [resultEq, SchoofProjective.addHost, mapPoint, leftZero]
    | false =>
      have leftNonzero : denote left.z ≠ 0 := by simpa using leftMeaning
      have leftFinite : (mapPoint denote left).z ≠ 0 := leftNonzero
      cases rightCheck : ops.isZero right.z with
      | none => simp [addHost, leftCheck, rightCheck] at returned
      | some flag =>
        have rightMeaning := laws.isZero right.z flag rightCheck
        cases flag with
        | true =>
          have rightZero : denote right.z = 0 := rightMeaning.mpr rfl
          have resultEq : result = left := by
            simpa [addHost, leftCheck, rightCheck] using returned.symm
          simp [resultEq, SchoofProjective.addHost, mapPoint, leftNonzero, rightZero]
        | false =>
          have rightNonzero : denote right.z ≠ 0 := by simpa using rightMeaning
          have rightFinite : (mapPoint denote right).z ≠ 0 := rightNonzero
          have hMeaning := crossX_meaning ops denote laws left right
          have rMeaning := crossY_meaning ops denote laws left right
          cases hCheck : ops.isZero (crossX ops left right) with
          | none => simp [addHost, leftCheck, rightCheck, hCheck] at returned
          | some flag =>
            have hZeroTest := laws.isZero _ flag hCheck
            rw [hMeaning] at hZeroTest
            cases flag with
            | false =>
              have hNonzero : SchoofProjective.crossX
                  (mapPoint denote left) (mapPoint denote right) ≠ 0 := by
                simpa using hZeroTest
              have resultEq : result = addDistinctFormula ops left right := by
                simpa [addHost, leftCheck, rightCheck, hCheck] using returned.symm
              rw [resultEq, addDistinctFormula_meaning ops denote laws]
              rw [SchoofProjective.addHost, ite_eq_right leftFinite,
                ite_eq_right rightFinite, ite_eq_right hNonzero]
            | true =>
              have hZero := hZeroTest.mpr rfl
              cases rCheck : ops.isZero (crossY ops left right) with
              | none => simp [addHost, leftCheck, rightCheck, hCheck, rCheck] at returned
              | some flag =>
                have rZeroTest := laws.isZero _ flag rCheck
                rw [rMeaning] at rZeroTest
                cases flag with
                | false =>
                  have rNonzero : SchoofProjective.crossY
                      (mapPoint denote left) (mapPoint denote right) ≠ 0 := by
                    simpa using rZeroTest
                  have resultEq : result = infinity ops := by
                    simpa [addHost, leftCheck, rightCheck, hCheck, rCheck] using returned.symm
                  rw [resultEq, infinity_meaning ops denote laws]
                  rw [SchoofProjective.addHost, ite_eq_right leftFinite,
                    ite_eq_right rightFinite, ite_eq_left hZero, ite_eq_right rNonzero]
                | true =>
                  have rZero := rZeroTest.mpr rfl
                  have doubled : doubleHost ops a left = some result := by
                    simpa [addHost, leftCheck, rightCheck, hCheck, rCheck] using returned
                  rw [doubleHost_meaning ops denote laws a left result doubled]
                  rw [SchoofProjective.addHost, ite_eq_right leftFinite,
                    ite_eq_right rightFinite, ite_eq_left hZero, ite_eq_left rZero]

end Cryptopals.SchoofIntegerProjective
