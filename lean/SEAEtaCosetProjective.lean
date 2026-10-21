import SEAEtaPrimeCosets
import SEAPrimeProjectiveLines
import Mathlib.Tactic

/-! The prime-level eta trace's coset representatives have precisely the
canonical projective first columns. This identifies its `ell+1` analytic
conjugate indices with directions in a two-dimensional prime torsion module.
The remaining geometric theorem must identify those directions with actual
elliptic-curve cyclic subgroups and their eta values. -/
namespace Cryptopals.SEAEtaCosetProjective

open SEAEtaPrimeCosets SEAPrimeProjectiveLines
open scoped MatrixGroups

def proposedRep (ell : ℕ) : Option (Fin ell) → SL(2, ℤ)
  | none => 1
  | some r => ordinaryRep (r.val : ℤ)

theorem identity_coordinate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] :
    coordinate ((1 : SL(2, ℤ)) 0 0 : ZMod ell)
      ((1 : SL(2, ℤ)) 1 0 : ZMod ell) = none := by
  simp [coordinate]

theorem ordinary_rep_coordinate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (r : ℤ) :
    coordinate ((ordinaryRep r) 0 0 : ZMod ell)
      ((ordinaryRep r) 1 0 : ZMod ell) = some (r : ZMod ell) := by
  rw [ordinaryRep_top_left, ordinaryRep_bottom_left]
  simpa only [representative, Int.cast_neg, Int.cast_one] using
    (coordinate_representative (F := ZMod ell) (some (r : ZMod ell)))

theorem proposed_rep_coordinate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    coordinate ((proposedRep ell index) 0 0 : ZMod ell)
      ((proposedRep ell index) 1 0 : ZMod ell) =
        index.map (fun r => (r.val : ZMod ell)) := by
  cases index with
  | none => exact identity_coordinate ell
  | some r =>
      simpa [proposedRep] using
        ordinary_rep_coordinate ell (r.val : ℤ)

noncomputable def firstColumnCoordinate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (A : SL(2, ℤ)) : Option (ZMod ell) :=
  coordinate (A 0 0 : ZMod ell) (A 1 0 : ZMod ell)

/-- Right multiplication by a prime-level upper-triangular matrix only
rescales the first column, so the projective coordinate descends to the
same coset quotient used by the analytic eta trace. -/
theorem coordinate_right_gamma0 (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (A H : SL(2, ℤ))
    (member : H ∈ CongruenceSubgroup.Gamma0 ell) :
    firstColumnCoordinate ell (A*H) = firstColumnCoordinate ell A := by
  have lower : (H 1 0 : ZMod ell) = 0 :=
    CongruenceSubgroup.Gamma0_mem.mp member
  have determinant :
      (H 0 0 : ZMod ell) * (H 1 1 : ZMod ell) -
        (H 0 1 : ZMod ell) * (H 1 0 : ZMod ell) = 1 := by
    have hdet := congrArg (fun n : ℤ => (n : ZMod ell)) H.det_coe
    simpa only [Matrix.det_fin_two, Int.cast_sub, Int.cast_mul,
      Int.cast_one] using hdet
  have upperNonzero : (H 0 0 : ZMod ell) ≠ 0 := by
    intro zero
    rw [zero, lower] at determinant
    simp at determinant
  have top : ((A*H) 0 0 : ZMod ell) =
      (H 0 0 : ZMod ell) * (A 0 0 : ZMod ell) := by
    simp [Matrix.SpecialLinearGroup.coe_mul, Matrix.mul_apply,
      Fin.sum_univ_two, lower]
    ring
  have bottom : ((A*H) 1 0 : ZMod ell) =
      (H 0 0 : ZMod ell) * (A 1 0 : ZMod ell) := by
    simp [Matrix.SpecialLinearGroup.coe_mul, Matrix.mul_apply,
      Fin.sum_univ_two, lower]
    ring
  unfold firstColumnCoordinate
  rw [top, bottom]
  exact coordinate_scale _ _ _ upperNonzero

/-- The explicit `Option (Fin ell)` coset classification is exactly the
projective first-column classification, for every integral determinant-one
matrix, not merely for the chosen representatives. -/
theorem coset_coordinate_eq_first_column (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    firstColumnCoordinate ell A =
      ((primeCosetEquiv ell prime).symm
        (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)).map
          (fun r => (r.val : ZMod ell)) := by
  let index : Option (Fin ell) :=
    (primeCosetEquiv ell prime).symm
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)
  have same : (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) =
      ⟦proposedRep ell index⟧ := by
    have h := (primeCosetEquiv ell prime).apply_symm_apply
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)
    change proposedCoset ell index = ⟦A⟧ at h
    have rep : proposedCoset ell index = ⟦proposedRep ell index⟧ := by
      cases index <;> rfl
    exact h.symm.trans rep
  have member : A⁻¹ * proposedRep ell index ∈ CongruenceSubgroup.Gamma0 ell :=
    QuotientGroup.leftRel_apply.mp (Quotient.exact same)
  have scaled := coordinate_right_gamma0 ell A (A⁻¹ * proposedRep ell index)
    member
  have exactRep : firstColumnCoordinate ell (proposedRep ell index) =
      firstColumnCoordinate ell A := by
    simpa [mul_assoc] using scaled
  rw [← exactRep]
  exact proposed_rep_coordinate ell index

end Cryptopals.SEAEtaCosetProjective
