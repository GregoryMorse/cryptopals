import JacobianScalarBits
import JacobianInfinityNormalization
import JacobianPrefixGroup

set_option autoImplicit false

/-! Exact descending-bit source loops for both host arithmetic choices.
The C# loop includes its two explicit infinity normalizations. -/
namespace Cryptopals.JacobianScalarSource

open IntegerJacobianArithmetic
open JacobianInfinityNormalization (canonicalInfinity Normal)

def step (p : Nat) (a : Int) (mode : Bool) (base : Option (Nat × Nat)) (point : Point) (bit : Nat) : Point :=
  let doubled := doubleCoordinates p a 1 mode point
  if bit = 0 then doubled else addFixed p a 1 mode doubled base

def run (p : Nat) (a : Int) (mode : Bool) (base : Option (Nat × Nat)) (scalar width : Nat) (point : Point) : Point :=
  JacobianScalarBits.source (step p a mode base) scalar width point

def cppStep (p : Nat) (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat) : Point :=
  let doubled := canonicalInfinity (doubleCoordinates p a 0 true point)
  if bit = 0 then doubled else canonicalInfinity (addFixed p a 0 true doubled base)

def cppRun (p : Nat) (a : Int) (base : Option (Nat × Nat)) (scalar width : Nat) (point : Point) : Point :=
  JacobianScalarBits.source (cppStep p a base) scalar width point

theorem step_true (p : Nat) (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat) :
    step p a true base point bit = IntegerJacobianScalar.step p a base point bit := rfl

variable (p : Nat) [Fact (Nat.Prime p)]

theorem step_choice (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat) (left right : Bool) :
    step p a left base point bit = step p a right base point bit := by
  dsimp only [step]
  rw [JacobianReductionModes.double_choice p a 1 point left right]
  split_ifs
  · rfl
  · exact JacobianReductionModes.add_choice p a 1 _ base left right

omit [Fact (Nat.Prime p)] in
theorem recursive_true (a : Int) (base : Option (Nat × Nat)) (width scalar : Nat) (point : Point) :
    JacobianScalarBits.recursive (step p a true base) width scalar point =
      IntegerJacobianScalar.run p a base width scalar point := by
  induction width generalizing scalar with
  | zero => rfl
  | succ width ih => simp only [JacobianScalarBits.recursive, ih, IntegerJacobianScalar.run, step_true]

theorem source_compute (a : Int) (base : Option (Nat × Nat)) (mode : Bool) (scalar width : Nat) (point : Point) :
    run p a mode base scalar width point = IntegerJacobianScalar.run p a base width scalar point := by
  have same : step p a mode base = step p a true base :=
    funext fun point => funext fun bit => step_choice p a base point bit mode true
  rw [run, JacobianScalarBits.source_recursive, same, recursive_true]

theorem source_canonical (a : Int) (base : Option (Nat × Nat)) (mode : Bool) (scalar width : Nat) (point : Point)
    (baseValid : AffineCanonicalCoordinates.Canonical p base) (valid : Canonical p point) :
    Canonical p (run p a mode base scalar width point) := by
  rw [source_compute]
  exact IntegerJacobianScalar.run_canonical p a base width scalar point baseValid valid

theorem step_normal (a : Int) (base : Option (Nat × Nat)) (mode : Bool) (point : Point) (bit : Nat)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) : Normal (step p a mode base point bit) := by
  dsimp only [step]
  split_ifs
  · exact JacobianInfinityNormalization.double_normal p a mode point twoNonzero valid
  · exact JacobianInfinityNormalization.add_normal p a mode _ base twoNonzero
      (double_canonical p a 1 mode point (Fact.out : Nat.Prime p).one_lt)
      (JacobianInfinityNormalization.double_normal p a mode point twoNonzero valid)

theorem cpp_step_exact (a : Int) (base : Option (Nat × Nat)) (point : Point) (bit : Nat)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) :
    cppStep p a base point bit = step p a true base point bit := by
  dsimp only [cppStep, step]
  rw [JacobianInfinityNormalization.double_exact p a true point twoNonzero valid]
  split_ifs
  · rfl
  · exact JacobianInfinityNormalization.add_exact p a true _ base twoNonzero
      (double_canonical p a 1 true point (Fact.out : Nat.Prime p).one_lt)
      (JacobianInfinityNormalization.double_normal p a true point twoNonzero valid)

theorem cpp_fold_exact (a : Int) (base : Option (Nat × Nat)) (digits : List Nat) (point : Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (baseValid : AffineCanonicalCoordinates.Canonical p base) (valid : Canonical p point) :
    digits.foldl (cppStep p a base) point = digits.foldl (step p a true base) point := by
  induction digits generalizing point with
  | nil => rfl
  | cons bit rest ih =>
      simp only [List.foldl_cons]
      rw [cpp_step_exact p a base point bit twoNonzero valid]
      exact ih _ (IntegerJacobianScalar.step_canonical p a base point bit baseValid)

theorem cpp_source_exact (a : Int) (base : Option (Nat × Nat)) (scalar width : Nat) (point : Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (baseValid : AffineCanonicalCoordinates.Canonical p base) (valid : Canonical p point) :
    cppRun p a base scalar width point = run p a true base scalar width point :=
  cpp_fold_exact p a base _ point twoNonzero baseValid valid

theorem source_group (a b : Int) (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (mode : Bool) (scalar width : Nat) (point : Point) (twoNonzero : (2 : ZMod p) ≠ 0)
    (within : scalar < 2 ^ width) (valid : Canonical p point)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p point) Q) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (run p a mode (AffineCanonicalCoordinates.pointCoordinates p P) scalar width point))
      (2 ^ width • Q + scalar • P) := by
  rw [source_compute]
  exact JacobianPrefixGroup.run_group p a b P Q width scalar point twoNonzero within valid represents

theorem cpp_group (a b : Int) (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (scalar width : Nat) (point : Point) (twoNonzero : (2 : ZMod p) ≠ 0)
    (within : scalar < 2 ^ width) (valid : Canonical p point)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p point) Q) :
    JacobianGroupArithmetic.Represents _ _
      (JacobianBatchDecode.importPoint p (cppRun p a (AffineCanonicalCoordinates.pointCoordinates p P) scalar width point))
      (2 ^ width • Q + scalar • P) := by
  rw [cpp_source_exact p a (AffineCanonicalCoordinates.pointCoordinates p P) scalar width point twoNonzero
    (AffineCanonicalCoordinates.export_canonical p (AffinePointArithmetic.encode P)) valid]
  exact source_group p a b P Q true scalar width point twoNonzero within valid represents

omit [Fact (Nat.Prime p)] in
theorem source_zero_width (a : Int) (base : Option (Nat × Nat)) (mode : Bool) (scalar : Nat) (point : Point) :
    run p a mode base scalar 0 point = point := rfl

omit [Fact (Nat.Prime p)] in
theorem cpp_zero_width (a : Int) (base : Option (Nat × Nat)) (scalar : Nat) (point : Point) :
    cppRun p a base scalar 0 point = point := rfl

end Cryptopals.JacobianScalarSource
