import SEAThreeMatrixCharacteristic
import SEAThreeAtkinMovedLine

set_option autoImplicit false

namespace Cryptopals.SEAThreeOrbitMatrix

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeEtaIndexedFrobenius SEAThreeProjectiveMatrixAction

/-- An exact nontrivial Frobenius orbit of the first genuine eta value
forces its geometric projective torsion line to move. -/
theorem first_line_moves_of_eta_orbit
    (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω (ZMod p))]
    (a b : ZMod p)
    [elliptic : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).IsElliptic]
    (two : (2 : Ω (ZMod p)) ≠ 0)
    (three : (3 : Ω (ZMod p)) ≠ 0)
    (notZero : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 1728)
    (order : Nat) (orderGreaterOne : 1 < order)
    (orbit : Function.minimalPeriod
      (fun x : Ω (ZMod p) => x ^ Nat.card (ZMod p))
      (etaIndex a b two three notZero not1728 none) = order) :
    let e := qCoordinateFrobenius a b three
    SEAAtkinProjectiveCoordinate.powerImage
      (e (1,0)).1 (e (0,1)).1
      (e (1,0)).2 (e (0,1)).2 1 none ≠ none := by
  let e := qCoordinateFrobenius a b three
  let eta := etaIndex a b two three notZero not1728
  have step := etaIndex_matrix_frobenius a b two three
    notZero not1728 none
  change SEAAtkinProjectiveCoordinate.powerImage
    (e (1,0)).1 (e (0,1)).1
    (e (1,0)).2 (e (0,1)).2 1 none ≠ none
  intro fixed
  have powerFixed : (eta none) ^ Nat.card (ZMod p) = eta none := by
    dsimp only at step
    rw [fixed] at step
    simpa only [Nat.card_eq_fintype_card] using step.symm
  have period :=
    (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (F := ZMod p) (K := Ω (ZMod p)) (eta none) 1).mpr
        (by simpa using powerFixed)
  have divides : order ∣ 1 := by
    rw [← orbit]
    exact period.minimalPeriod_dvd
  have small : order ≤ 1 := Nat.le_of_dvd (by decide) divides
  omega

/-- The first eta orbit suffices to identify both trace and determinant
of the actual level-three Frobenius matrix with point-count values. -/
theorem trace_and_determinant_of_eta_orbit
    (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω (ZMod p))]
    (a b : ZMod p)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).IsElliptic]
    (two : (2 : Ω (ZMod p)) ≠ 0)
    (three : (3 : Ω (ZMod p)) ≠ 0)
    (notZero : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 1728)
    (order : Nat) (orderGreaterOne : 1 < order)
    (orbit : Function.minimalPeriod
      (fun x : Ω (ZMod p) => x ^ Nat.card (ZMod p))
      (etaIndex a b two three notZero not1728 none) = order) :
    let e := qCoordinateFrobenius a b three
    (e (1,0)).1 + (e (0,1)).2 =
        ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) ∧
    (e (1,0)).1 * (e (0,1)).2 -
      (e (0,1)).1 * (e (1,0)).2 =
        (Nat.card (ZMod p) : ZMod 3) := by
  let e := qCoordinateFrobenius a b three
  have moved := first_line_moves_of_eta_orbit p a b two three
    notZero not1728 order orderGreaterOne orbit
  have characteristic := SEAThreeTraceBridge.qCoordinateFrobenius_characteristic
    a b three
  exact ⟨trace_of_nonfixed_first_line e
    (Nat.card (ZMod p) : ZMod 3)
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3)
    characteristic moved,
    determinant_of_nonfixed_first_line e
      (Nat.card (ZMod p) : ZMod 3)
      ((shortModel a b).toAffine.frobeniusTrace : ZMod 3)
      characteristic moved⟩

end Cryptopals.SEAThreeOrbitMatrix
