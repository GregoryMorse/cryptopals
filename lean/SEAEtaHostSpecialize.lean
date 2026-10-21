import SEAEtaRelationSpecialization
import SchoofIntBridge

set_option autoImplicit false

/-! The eta relation stores both polynomial variables low-first. Both hosts
specialize its Y rows by scanning each row backward with a modular Horner
loop, retaining the original low-first X array. -/
namespace Cryptopals.SEAEtaHostSpecialize

open Polynomial SchoofTorsionRing SchoofIntBridge

def specializeRow (p : Nat) (j : Int) : List Int → Int
  | [] => 0
  | coefficient :: tail => (coefficient + j * specializeRow p j tail) % p

def specializeRows (p : Nat) (j : Int) (rows : List (List Int)) :
    List Int := rows.map (specializeRow p j)

theorem specialize_row_correct (p : Nat) (j : Int)
    (row : List Int) :
    (specializeRow p j row : ZMod p) =
      Polynomial.eval (j : ZMod p)
        (fromCoefficients (castCoefficients p row)) := by
  induction row with
  | nil => simp [specializeRow, castCoefficients, fromCoefficients_empty]
  | cons coefficient tail ih =>
      simp only [specializeRow, cast_mod, castCoefficients,
        fromCoefficients_cons, Polynomial.eval_add, Polynomial.eval_C,
        Polynomial.eval_mul, Polynomial.eval_X]
      simp only [Int.cast_add, Int.cast_mul]
      rw [ih]

/-- The complete source result denotes the polynomial obtained by
evaluating each integer Y row at the supplied `j` modulo `p`. -/
theorem specialize_rows_correct (p : Nat) (j : Int)
    (rows : List (List Int)) :
    fromCoefficients (castCoefficients p (specializeRows p j rows)) =
      fromCoefficients
        (rows.map (fun row => Polynomial.eval (j : ZMod p)
          (fromCoefficients (castCoefficients p row)))) := by
  induction rows with
  | nil => rfl
  | cons row tail ih =>
      simp only [specializeRows, List.map_cons, castCoefficients,
        fromCoefficients_cons]
      rw [specialize_row_correct]
      simpa only [specializeRows] using congrArg
        (fun q : (ZMod p)[X] =>
          C (Polynomial.eval (j : ZMod p)
            (fromCoefficients (castCoefficients p row))) + X * q) ih

end Cryptopals.SEAEtaHostSpecialize
