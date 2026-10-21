import SchoofRootCount
import SchoofTorsionFibers

/-! Convert an odd-torsion point count into the exact number of distinct
    division-polynomial roots required by the modeled host checks. -/
namespace Cryptopals.SchoofTorsionCountBridge

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofCheckedDecision
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Polynomial

/-- If the classical odd torsion has `ell²-1` nonzero points and every one
    zeros `preΨ_ell`, the two-to-one x-fiber theorem supplies precisely the
    root count needed to pass both Python/C# initial inverse checks. -/
theorem initial_checks_of_full_odd_torsion (p : Nat)
    [Fact (Nat.Prime p)] (a b : Int)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : Nat) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List Int))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial cubicArray : List Int) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (cubicCanonical : normalizeFieldArray p cubicArray = cubicArray)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        cubic (a : ZMod p) (b : ZMod p))
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic]
    (points : Finset (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point)
    (torsion : ∀ point ∈ points, point ≠ 0 ∧ ell • point = 0)
    (closed : ∀ point ∈ points, -point ∈ points)
    (full : points.card = ell ^ 2 - 1)
    (vanishes : ∀ point ∈ points,
      ((SchoofTorsionRing.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ
        (ell : ℤ)).eval
          (xCoord ((algebraMap (ZMod p) K) (a : ZMod p))
            ((algebraMap (ZMod p) K) (b : ZMod p)) point) = 0) :
    CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial cubicArray := by
  let curveA := (algebraMap (ZMod p) K) (a : ZMod p)
  let curveB := (algebraMap (ZMod p) K) (b : ZMod p)
  let roots := points.image (xCoord curveA curveB)
  have paired := finite_odd_torsion_x_count curveA curveB points ell
    odd torsion closed
  have enough : (ell ^ 2 - 1) / 2 ≤ roots.card := by
    change (ell ^ 2 - 1) / 2 ≤
      (points.image (xCoord curveA curveB)).card
    rw [full] at paired
    omega
  apply SchoofRootCount.source_odd_initial_checks_of_classical_roots
    p a b nonsingular ell odd large primeToField source represents
    initial cubicArray scalar scalarNonzero modulusRepresentation
    canonical cubicCanonical cubicRepresentation roots
  · intro x member
    obtain ⟨point, pointMember, rfl⟩ := Finset.mem_image.mp member
    exact vanishes point pointMember
  · exact enough

end Cryptopals.SchoofTorsionCountBridge
