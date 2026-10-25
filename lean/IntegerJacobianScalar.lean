import IntegerJacobianArithmetic

set_option autoImplicit false

/-! Binary scalar evaluation with complete reduced mixed-Jacobian
updates. The proof covers every prefix; numeric certificates can use
small independently checked blocks without reducing the abstract group. -/
namespace Cryptopals.IntegerJacobianScalar

open IntegerJacobianArithmetic

def step (p : Nat) (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat) : Point :=
  let doubled := doubleCoordinates p a 1 true point
  if bit = 0 then doubled else addFixed p a 1 true doubled base

def run (p : Nat) (a : Int) (base : Option (Nat × Nat)) : Nat → Nat → Point → Point
  | 0, _, point => point
  | count + 1, scalar, point => step p a base (run p a base count (scalar / 2) point) (scalar % 2)

variable (p : Nat) [Fact (Nat.Prime p)]

theorem step_canonical (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat)
    (baseValid : AffineCanonicalCoordinates.Canonical p base) :
    Canonical p (step p a base point bit) := by
  have oneBound := (Fact.out : Nat.Prime p).one_lt
  dsimp only [step]
  split_ifs
  · exact double_canonical p a 1 true point oneBound
  · exact add_canonical p a 1 true _ base oneBound (double_canonical p a 1 true point oneBound) baseValid

theorem run_canonical (a : Int) (base : Option (Nat × Nat)) (count scalar : Nat) (point : Point)
    (baseValid : AffineCanonicalCoordinates.Canonical p base) (valid : Canonical p point) :
    Canonical p (run p a base count scalar point) := by
  induction count generalizing scalar with
  | zero => exact valid
  | succ count _ih => exact step_canonical p a base _ _ baseValid

theorem step_group (a b : Int) (basePoint : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (point : Point) (coefficient bit : Nat) (twoNonzero : (2 : ZMod p) ≠ 0) (bitBound : bit < 2)
    (valid : Canonical p point)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p point) (coefficient • basePoint)) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (step p a (AffineCanonicalCoordinates.pointCoordinates p basePoint) point bit))
      ((2 * coefficient + bit) • basePoint) := by
  have doubled := double_group p a b 1 true point (coefficient • basePoint) twoNonzero valid represents
  have doubledValid := double_canonical p a 1 true point (Fact.out : Nat.Prime p).one_lt
  by_cases zero : bit = 0
  · simpa only [step, zero, ↓reduceIte, Nat.add_zero, two_mul, add_nsmul] using doubled
  · have one : bit = 1 := by omega
    have added := add_group p a b 1 true _ (coefficient • basePoint + coefficient • basePoint) basePoint
      twoNonzero doubledValid doubled
    simpa only [step, one, Nat.one_ne_zero, ↓reduceIte, two_mul, add_nsmul, one_nsmul] using added

theorem run_group (a b : Int) (basePoint : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (count scalar : Nat) (point : Point) (coefficient : Nat) (twoNonzero : (2 : ZMod p) ≠ 0)
    (scalarBound : scalar < 2 ^ count) (valid : Canonical p point)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p point) (coefficient • basePoint)) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (run p a (AffineCanonicalCoordinates.pointCoordinates p basePoint) count scalar point))
      ((2 ^ count * coefficient + scalar) • basePoint) := by
  induction count generalizing scalar with
  | zero =>
      have zero : scalar = 0 := by simp only [pow_zero] at scalarBound; omega
      simpa only [run, pow_zero, one_mul, zero, Nat.add_zero] using represents
  | succ count ih =>
      have smaller : scalar / 2 < 2 ^ count :=
        (Nat.div_lt_iff_lt_mul (by decide : 0 < 2)).2 (by simpa only [pow_succ] using scalarBound)
      have previous := ih (scalar / 2) smaller
      have previousValid := run_canonical p a (AffineCanonicalCoordinates.pointCoordinates p basePoint) count (scalar / 2) point
        (AffineCanonicalCoordinates.export_canonical p (AffinePointArithmetic.encode basePoint)) valid
      have result := step_group p a b basePoint _ _ (scalar % 2) twoNonzero (Nat.mod_lt _ (by decide)) previousValid previous
      have coefficientIdentity : 2 * (2 ^ count * coefficient + scalar / 2) + scalar % 2 =
          2 ^ (count + 1) * coefficient + scalar := by
        rw [pow_succ]
        have division := Nat.mod_add_div scalar 2
        nlinarith
      simpa only [run, coefficientIdentity] using result

end Cryptopals.IntegerJacobianScalar
