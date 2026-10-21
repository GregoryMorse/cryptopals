import SEAElkiesOdeArrayModel

set_option autoImplicit false

/-! The functional-array target recurrence used by the Python/C# manual
route is the actual short-curve invariant-coordinate stream through the
finite precision read by Elkies extraction. -/
namespace Cryptopals.SEAElkiesHostTargetCells

open SEAElkiesOdeArrayModel SEAElkiesWpHostBridge

noncomputable def hostCurveCoefficient
    {F : Type*} [Field F] (a b : F) (d k : ℕ) : F :=
  hostRows a b (d - 1) (k + 1)

theorem host_curve_coefficient_eq_actual
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) (k : ℕ) (within : k < d) :
    hostCurveCoefficient a b d k =
      actualSourceCoefficients a b (2 * d + 1) (by omega) k := by
  unfold hostCurveCoefficient actualSourceCoefficients
  exact accepted_host_rows_match_actual
    p d degree bound a b (k + 1) (by omega)

end Cryptopals.SEAElkiesHostTargetCells
