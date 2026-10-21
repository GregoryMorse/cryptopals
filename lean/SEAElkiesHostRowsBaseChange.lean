import SEAElkiesHostTargetCells
import SEAVeluTargetMap

set_option autoImplicit false

/-! The mathematical model of the hosts' coefficient loop commutes with
extension of the coefficient field. In particular, an accepted kernel over
an algebraic closure can use the same rows computed modulo the base prime. -/
namespace Cryptopals.SEAElkiesHostRowsBaseChange

open SEAElkiesOdeArrayModel SEAElkiesHostTargetCells
open SEAVeluTargetMap

theorem host_next_map
    {F E : Type*} [Field F] [Field E] (f : F →+* E)
    (u : ℕ → F) (a b : F) (n : ℕ) :
    f (hostNext u a b n) = hostNext (f ∘ u) (f a) (f b) n := by
  simp only [hostNext, map_mul, map_sub, map_sum, map_natCast, map_inv₀,
    map_one, Function.comp_apply]
  split_ifs <;> simp

theorem host_rows_map
    {F E : Type*} [Field F] [Field E] (f : F →+* E)
    (a b : F) (m k : ℕ) :
    f (hostRows a b m k) = hostRows (f a) (f b) m k := by
  induction m generalizing k with
  | zero =>
      simp [hostRows]
  | succ m ih =>
      rw [hostRows, hostRows]
      simp only [Function.update_apply]
      split_ifs with here
      · rw [host_next_map]
        congr 1
        funext i
        exact ih i
      · exact ih k

theorem host_curve_coefficient_map
    {F E : Type*} [Field F] [Field E] (f : F →+* E)
    (a b : F) (d k : ℕ) :
    f (hostCurveCoefficient a b d k) =
      hostCurveCoefficient (f a) (f b) d k := by
  exact host_rows_map f a b (d - 1) (k + 1)

/-- Once an accepted source target identifies the quotient coefficients in
an extension field, the actual host recurrence is the image of its base-field
calculation. This is independent of whether the kernel splits over the base. -/
theorem accepted_target_host_rows_map
    {F E : Type*} [Field F] [Field E] (f : F →+* E)
    (target : F × F × F) (A B s : E) (d k : ℕ)
    (accepted : mapTarget f target = (A, B, s)) :
    hostCurveCoefficient A B d k =
      f (hostCurveCoefficient target.1 target.2.1 d k) := by
  have hA : f target.1 = A := congrArg Prod.fst accepted
  have hB : f target.2.1 = B := congrArg (fun t => t.2.1) accepted
  rw [← hA, ← hB, ← host_curve_coefficient_map]

end Cryptopals.SEAElkiesHostRowsBaseChange
