import SEAPointScanWork
import SEAPointRootMeaning
import AffineCoordinateValidation

set_option autoImplicit false
set_option Elab.async false

/-! Every generated tuple is a canonical point, with the source root
sign. The smooth-curve domain converts those tuples to the actual group
points needed by later scalar/table operations. -/
namespace Cryptopals.SEAPointScanMeaning

open SEAPointScanProgram

def Valid (p : Nat) (a b : Int) (point : Coordinates) : Prop :=
  point.1 < p ∧ point.2 < p ∧ point.2 ≤ p - point.2 ∧
    (point.2 : ZMod p)^2 = (point.1 : ZMod p)^3 + (a : ZMod p) * point.1 + b

theorem run_valid (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates) (fieldLimit : limit ≤ p)
    (fits : index + remaining ≤ limit) (valid : ∀ point ∈ points, Valid p a b point) :
    ∀ point ∈ (run csharp p a b limit remaining index points).points, Valid p a b point := by
  induction remaining generalizing index points with
  | zero => exact valid
  | succ remaining ih =>
      rw [run]
      dsimp only
      split
      · exact valid
      · exact ih (index + 1) points (by omega) valid
      · rename_i y returned
        have root := SEAPointRhsWork.returned_root csharp p a b index y returned
        have minimum := SEAPointRootMeaning.returned_minimum csharp p large a b index y returned
        apply ih (index + 1) (points ++ [(index, y)]) (by omega)
        intro point member
        rcases List.mem_append.mp member with old | fresh
        · exact valid point old
        · have same := List.mem_singleton.mp fresh
          subst point
          exact ⟨by omega, root.2, minimum, root.1⟩

theorem computed_valid (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    (budget : Nat) (verified : Bool) :
    ∀ point ∈ (compute csharp p a b budget verified).points, Valid p a b point := by
  unfold compute
  dsimp only
  split
  · simp
  · exact run_valid csharp p large a b (min p p.size) (min p p.size) 0 []
      (Nat.min_le_left _ _) (by omega) (by simp)

theorem contains_generated (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    (budget : Nat) (verified : Bool) (point : Coordinates) (member : point ∈ (compute csharp p a b budget verified).points) :
    AffineCoordinateValidation.contains p a b (some point) = true := by
  obtain ⟨xRange, yRange, _, equation⟩ := computed_valid csharp p large a b budget verified point member
  rw [AffineCoordinateValidation.finite_guard, AffineCoordinateValidation.short_equation]
  exact ⟨xRange, yRange, equation⟩

theorem generated_group_point (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (a b : Int)
    [(AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (budget : Nat) (verified : Bool) (point : Coordinates) (member : point ∈ (compute csharp p a b budget verified).points) :
    ∃ geometric : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point,
      AffineCanonicalCoordinates.pointCoordinates p geometric = some point :=
  (AffineCoordinateValidation.contains_iff_point p a b (some point)).mp
    (contains_generated csharp p large a b budget verified point member)

end Cryptopals.SEAPointScanMeaning
