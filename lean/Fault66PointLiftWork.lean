import Fault66PointLiftNonresidue
import Fault66IntegerRhs
import SEAModularRootEntryWork
import AffineMembershipWork
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Price the manual Tonelli entry on the raw signed cubic used by the
challenge-66 point lift. The exact nonresidue witness permits a one-attempt
scan. The candidate coordinate is first reduced to the 128-bit field. This
file prices the root body; the surrounding point-construction guard and
host manual-route adoption remain separate. -/
namespace Cryptopals.Fault66PointLiftWork

open Cryptopals.Fault66PointLiftNonresidue
open Cryptopals.Fault66IntegerRhs

theorem raw_rhs_size (x : Nat) (hx : x < field) :
    (rhsInt x).natAbs.size ≤ 388 := by
  have envelope := Cryptopals.AffineMembershipWork.equation_operand_height
    field (-95051) 11279326 x 0 (by decide) hx.le
      (by omega) (by decide) (by decide)
  have member : rhsInt x ∈
      Cryptopals.AffineMembershipWork.equationFootprint
        field (-95051) 11279326 x 0 := by
    have same : rhsInt x =
        (x : Int) * x * x + (-95051 : Int) * x + 11279326 := by
      unfold rhsInt
      ring
    rw [same]
    simp [Cryptopals.AffineMembershipWork.equationFootprint]
  have height := envelope (rhsInt x) member
  have result := Cryptopals.AffineIntegerHeight.expression_binary_size
    field 128 (by decide : field < 2 ^ 128) (rhsInt x) height
  simpa only using result

theorem one_attempt_root_work (csharp : Bool) (x : Nat) (hx : x < field) :
    (Cryptopals.SEAModularRootEntryWork.compute csharp field 1 (rhsInt x)).work ≤
      Cryptopals.SEAModularRootEntryWork.budget csharp field 1 388 := by
  exact Cryptopals.SEAModularRootEntryWork.complete_cost
    csharp field 1 388 (rhsInt x)
      (by decide : 1 ≤ field.size) (raw_rhs_size x hx)

def pointLiftCost (csharp : Bool) (x : Nat) : Nat :=
  Cryptopals.AffineMembershipWork.equationCost
    field (-95051) 11279326 x 0 +
  (Cryptopals.SEAModularRootEntryWork.compute
    csharp field 1 (rhsInt x)).work +
  8 * (field.size + 1) + 20

def pointLiftBudget (csharp : Bool) : Nat :=
  9 * (6 * 128 + 9) ^ 2 +
  Cryptopals.SEAModularRootEntryWork.budget csharp field 1 388 +
  8 * (128 + 1) + 20

theorem point_lift_cost_le (csharp : Bool) (x : Nat) (hx : x < field) :
    pointLiftCost csharp x ≤ pointLiftBudget csharp := by
  have formula := Cryptopals.AffineMembershipWork.equation_cost_bound
    field 128 (-95051) 11279326 x 0
      (by decide : 0 < field) (by decide : field < 2 ^ 128)
      hx.le (by decide : 0 ≤ field)
      (by decide : |(-95051 : Int)| ≤ field)
      (by decide : |(11279326 : Int)| ≤ field)
  have root := one_attempt_root_work csharp x hx
  have size : field.size ≤ 128 := Nat.size_le.2 (by decide : field < 2 ^ 128)
  unfold pointLiftCost pointLiftBudget
  omega

def scanPointLiftCost (csharp : Bool) (coordinates : List Nat) : Nat :=
  (coordinates.map (pointLiftCost csharp)).sum

theorem scan_point_lift_cost_le (csharp : Bool) (coordinates : List Nat)
    (valid : ∀ x ∈ coordinates, x < field) :
    scanPointLiftCost csharp coordinates ≤
      coordinates.length * pointLiftBudget csharp := by
  induction coordinates with
  | nil => simp [scanPointLiftCost]
  | cons x rest ih =>
      have current := point_lift_cost_le csharp x (valid x (by simp))
      have tail : ∀ y ∈ rest, y < field := by
        intro y hy
        exact valid y (by simp [hy])
      have sum := Nat.add_le_add current (ih tail)
      simp only [scanPointLiftCost, List.map_cons, List.sum_cons,
        List.length_cons, Nat.succ_mul] at *
      omega

theorem full_width_point_lift_scan_cost (csharp : Bool)
    (coordinates : List Nat)
    (valid : ∀ x ∈ coordinates, x < field)
    (count : coordinates.length ≤ 2 ^ 26 - 2) :
    scanPointLiftCost csharp coordinates ≤
      (2 ^ 26 - 2) * pointLiftBudget csharp := by
  exact (scan_point_lift_cost_le csharp coordinates valid).trans
    (Nat.mul_le_mul_right _ count)

end Cryptopals.Fault66PointLiftWork
