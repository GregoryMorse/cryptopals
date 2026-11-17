import TwistParameters60
import ConcreteCanonicalResidueCompletion
import CompleteSignParity
import CompleteIntervalWalk
import TwistCoordinateFiber60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistCompletion60
open TwistParameters60 ConcreteCurve ConcreteChallenge60Sign

abbrev MPoint := (MontgomeryLadder.curve (534 : F)).Point
abbrev CPoint := ConcreteCanonicalResidueCompletion.CPoint

instance : (AffinePointArithmetic.curve ((-95051 : Int) : ZMod field)
    ((11279326 : Int) : ZMod field)).IsElliptic := by
  convert ConcreteCurve.base_elliptic using 1 <;>
    norm_num [AffinePointArithmetic.curve, ConcreteCurve.curve, ConcreteCurve.F, field] <;> rfl

theorem zero_coordinate_self_neg (point : MPoint)
    (zero : (MontgomeryLadder.groupX (534 : F) point).getD 0 = 0) : point = -point := by
  cases point with
  | zero => rfl
  | some u y valid =>
      have uZero : u = 0 := zero
      have equation := valid.1
      rw [(MontgomeryLadder.curve (534 : F)).equation_iff] at equation
      have square : y^2 = 0 := by simpa [MontgomeryLadder.curve, uZero] using equation
      have yZero : y = 0 := by
        by_contra nonzero
        exact (pow_ne_zero 2 nonzero) square
      subst y
      rw [WeierstrassCurve.Affine.Point.neg_some]
      simp [WeierstrassCurve.Affine.negY, MontgomeryLadder.curve]
      rfl

theorem public_zero_iff (secret : Nat) (within : secret < baseOrder) :
    ProjectiveIntegerLadder.ladder field 534 4 secret width = 0 ↔ secret = 0 := by
  constructor
  · intro zero
    have bounded := within.trans scalar_room
    have geometry := ConcreteProjectiveIntegerLadder.base_scalar_field secret width bounded
    change (ProjectiveIntegerLadder.ladder field 534 4 secret width : F) = _ at geometry
    have encodedZero : (MontgomeryLadder.groupX (534 : F) (secret • publishedMontgomeryBase)).getD 0 = 0 := by
      rw [zero] at geometry
      exact geometry.symm
    have period : baseOrder • (secret • publishedMontgomeryBase) = 0 := by
      rw [← mul_nsmul, Nat.mul_comm secret baseOrder, mul_nsmul]
      have basePeriod : baseOrder • publishedMontgomeryBase = 0 := by
        rw [show baseOrder = challenge60Order by rfl, ← publishedMontgomeryBase_exact_order]
        exact addOrderOf_nsmul_eq_zero _
      rw [basePeriod, nsmul_zero]
    have groupZero := TwistCoordinateFiber60.odd_period_self_neg baseOrder
      (secret • publishedMontgomeryBase) odd_base_order period
      (zero_coordinate_self_neg _ encodedZero)
    exact ConcreteChallenge60ScalarGeometry.scalar_injective within (by decide +kernel)
      (by simpa only [zero_nsmul] using groupZero)
  · rintro rfl
    have value := ConcreteProjectiveIntegerLadder.base_scalar_value 0 width (by decide +kernel)
    change ProjectiveIntegerLadder.ladder field 534 4 0 width = _ at value
    simpa only [zero_nsmul, MontgomeryLadder.groupX, Option.getD_none, ZMod.val_zero] using value

/-- Decode the public reduced coordinate before adding the short-curve
shift. Infinity is not incorrectly lifted as the finite coordinate 178. -/
def publicInput (coordinate : Nat) : Option Int :=
  if coordinate = 0 then none else some ((coordinate : Int) + 178)

theorem actual_public_input (secret : Nat) (within : secret < baseOrder) :
    (publicInput (ProjectiveIntegerLadder.ladder field 534 4 secret width)).map
      (AffineCanonicalCoordinates.normalize field) =
        CanonicalPointSigns.coordinate field (-95051) 11279326
          (secret • ConcreteCanonicalResidueCompletion.base) := by
  by_cases zero : secret = 0
  · subst secret
    rw [(public_zero_iff 0 within).mpr rfl]
    rfl
  · have nonzero := not_congr (public_zero_iff secret within)
    rw [publicInput, ite_eq_right (nonzero.mpr zero)]
    exact (ConcreteCanonicalResidueCompletion.public_short_coordinate secret (by omega) within).symm

def stride : Nat := 37220200115549684379403037

/-- The proposal is the actual bounded tame/wild computation. Completeness
comes from the independently proved manual BSGS fallback after exhaustion. -/
noncomputable def proposal (jump : CPoint → Nat) (tameFuel wildFuel : Nat)
    (point : CPoint) (residue : Nat) : Option Nat :=
  (CompleteIntervalWalk.trial
    (Multiplicative.ofAdd (stride • ConcreteCanonicalResidueCompletion.base))
    (Multiplicative.ofAdd (point - residue • ConcreteCanonicalResidueCompletion.base))
    (fun value => jump value.toAdd) 0
    (BoundedResidueCompletion.upper baseOrder stride residue) tameFuel wildFuel).1

theorem proposal_work (jump : CPoint → Nat) (tameFuel wildFuel : Nat)
    (point : CPoint) (residue : Nat) :
    (CompleteIntervalWalk.trial
      (Multiplicative.ofAdd (stride • ConcreteCanonicalResidueCompletion.base))
      (Multiplicative.ofAdd (point - residue • ConcreteCanonicalResidueCompletion.base))
      (fun value => jump value.toAdd) 0
      (BoundedResidueCompletion.upper baseOrder stride residue) tameFuel wildFuel).2 ≤ tameFuel + wildFuel :=
  CompleteIntervalWalk.trial_cost_le _ _ _ _ _ _ _

noncomputable def finish (publicCoordinate : Nat) (residues : List Nat)
    (parity : Option Nat) (jump : CPoint → Nat) (tameFuel wildFuel : Nat) : Option Nat :=
  parity.bind fun bit =>
    (CompleteSignParity.finishPublic field (-95051) 11279326
      ConcreteCanonicalResidueCompletion.base baseOrder stride (publicInput publicCoordinate)
      residues (proposal jump tameFuel wildFuel) bit).1

theorem complete_recovery (secret : Nat) (within : secret < baseOrder)
    (residues : List Nat) (jump : CPoint → Nat) (tameFuel wildFuel : Nat)
    (canonical : ∀ residue ∈ residues, residue < stride)
    (represented : secret % stride ∈ residues) :
    finish (ProjectiveIntegerLadder.ladder field 534 4 secret width) residues
      (some (secret % 2)) jump tameFuel wildFuel = some secret := by
  exact CompleteSignParity.public_complete_recovery field (-95051) 11279326 (by decide +kernel)
    ConcreteCanonicalResidueCompletion.base baseOrder stride _ residues (proposal jump tameFuel wildFuel)
    secret odd_base_order ConcreteCanonicalResidueCompletion.base_order (by decide +kernel) within
    canonical (by decide +kernel) represented (actual_public_input secret within)

end Cryptopals.TwistCompletion60
