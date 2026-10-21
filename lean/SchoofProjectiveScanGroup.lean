import SchoofProjectiveGroup

/-! Reusable finite Jacobian-doubling bridge from a checked host output
    to Mathlib's elliptic-curve group operation. -/
namespace Cryptopals.SchoofProjectiveScanGroup

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [DecidableEq K]

theorem host_double_output_on_curve (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : Point K) (finite : point.z ≠ 0)
    (twoNonzero : (2 : K) ≠ 0)
    (onCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3))
    (outputFinite : (doubleHost a point).z ≠ 0) :
    (shortCurve a b).Nonsingular
      ((doubleHost a point).x / (doubleHost a point).z ^ 2)
      ((doubleHost a point).y / (doubleHost a point).z ^ 3) := by
  have meaning : affine (doubleHost a point) =
      groupAffine a b
        (decode a b point onCurve + decode a b point onCurve) := by
    simpa [decode, finite] using
      (host_double_eq_group a b point finite twoNonzero (onCurve finite))
  exact affine_eq_group_onCurve a b _ _ meaning outputFinite

theorem decode_host_double (a b : K)
    [(shortCurve a b).IsElliptic]
    (point : Point K) (finite : point.z ≠ 0)
    (twoNonzero : (2 : K) ≠ 0)
    (onCurve : ∀ _h : point.z ≠ 0,
      (shortCurve a b).Nonsingular
        (point.x / point.z ^ 2) (point.y / point.z ^ 3))
    (outputFinite : (doubleHost a point).z ≠ 0) :
    decode a b (doubleHost a point)
        (fun _ => host_double_output_on_curve a b point finite
          twoNonzero onCurve outputFinite) =
      decode a b point onCurve + decode a b point onCurve := by
  apply groupAffine_injective a b
  rw [groupAffine_decode]
  simpa [decode, finite] using
    (host_double_eq_group a b point finite twoNonzero (onCurve finite))

/-- A finite host scan equality is an equality of genuine curve-group
    points after decoding each projective representative. -/
theorem host_scan_implies_group_equation (a b : K)
    [(shortCurve a b).IsElliptic]
    (left right image : Point K)
    (twoNonzero : (2 : K) ≠ 0)
    (imageFinite : image.z ≠ 0)
    (leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3))
    (rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3))
    (imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3))
    (middleFinite : (doubleHost a image).z ≠ 0)
    (targetFinite : (addHost a left right).z ≠ 0)
    (candidateFinite : (doubleHost a (doubleHost a image)).z ≠ 0)
    (scan : samePoint (addHost a left right)
      (doubleHost a (doubleHost a image))) :
    decode a b left leftOnCurve + decode a b right rightOnCurve =
      4 • decode a b image imageOnCurve := by
  let middle := doubleHost a image
  let middleOnCurve : ∀ _h : middle.z ≠ 0,
      (shortCurve a b).Nonsingular
        (middle.x / middle.z ^ 2) (middle.y / middle.z ^ 3) :=
    fun _ => host_double_output_on_curve a b image imageFinite
      twoNonzero imageOnCurve middleFinite
  let targetOnCurve : ∀ _h : (addHost a left right).z ≠ 0,
      (shortCurve a b).Nonsingular
        ((addHost a left right).x / (addHost a left right).z ^ 2)
        ((addHost a left right).y / (addHost a left right).z ^ 3) :=
    fun _ => host_add_onCurve a b left right twoNonzero
      leftOnCurve rightOnCurve targetFinite
  let candidateOnCurve : ∀ _h : (doubleHost a middle).z ≠ 0,
      (shortCurve a b).Nonsingular
        ((doubleHost a middle).x / (doubleHost a middle).z ^ 2)
        ((doubleHost a middle).y / (doubleHost a middle).z ^ 3) :=
    fun _ => host_double_output_on_curve a b middle middleFinite
      twoNonzero middleOnCurve candidateFinite
  have decoded :=
    (samePoint_iff_decode_eq a b (addHost a left right)
      (doubleHost a middle) targetOnCurve candidateOnCurve).mp scan
  have targetMeaning := decode_host_add_eq_group a b left right
    twoNonzero leftOnCurve rightOnCurve
  have candidateMeaning := decode_host_double a b middle middleFinite
    twoNonzero middleOnCurve candidateFinite
  have middleMeaning := decode_host_double a b image imageFinite
    twoNonzero imageOnCurve middleFinite
  rw [targetMeaning, candidateMeaning, middleMeaning] at decoded
  calc
    decode a b left leftOnCurve + decode a b right rightOnCurve =
        decode a b image imageOnCurve + decode a b image imageOnCurve +
          (decode a b image imageOnCurve + decode a b image imageOnCurve) :=
      decoded
    _ = 4 • decode a b image imageOnCurve := by abel

end Cryptopals.SchoofProjectiveScanGroup
