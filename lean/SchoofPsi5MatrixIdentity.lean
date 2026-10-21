import SchoofFrobeniusMatrix

/-! The exact characteristic polynomial implied by the published
    five-torsion Frobenius-square certificate. -/
namespace Cryptopals.SchoofPsi5MatrixIdentity

open Matrix

theorem square_two_trace_zero_det_three :
    ∀ M : Matrix (Fin 2) (Fin 2) (ZMod 5),
      M * M = (2 : ZMod 5) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 5)) →
        M.trace = 0 ∧ M.det = 3 := by
  set_option maxRecDepth 8192 in
  decide

/-- An everywhere-valid Frobenius-square identity on the rank-two
    five-torsion module forces the actual matrix trace and determinant.
    The geometric square identity is kept as the explicit certificate
    obligation. -/
theorem invariants_of_square_two_action
    {G : Type*} [AddCommGroup G] [Module (ZMod 5) G]
    (coordinates : G ≃ₗ[ZMod 5] (Fin 2 → ZMod 5))
    (f : G →ₗ[ZMod 5] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod 5))
    (represents : ∀ point : G,
      coordinates (f point) = M *ᵥ coordinates point)
    (square : ∀ point : G, f (f point) = 2 • point) :
    M.trace = 0 ∧ M.det = 3 := by
  have matrixSquare :
      M * M = (2 : ZMod 5) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 5)) := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v :=
      coordinates.apply_symm_apply v
    calc
      (M * M) *ᵥ v = M *ᵥ (M *ᵥ v) :=
        (Matrix.mulVec_mulVec v M M).symm
      _ = M *ᵥ (M *ᵥ coordinates point) := by rw [hp]
      _ = M *ᵥ coordinates (f point) := by rw [represents point]
      _ = coordinates (f (f point)) := (represents (f point)).symm
      _ = coordinates (2 • point) := by rw [square point]
      _ = (2 : ZMod 5) • v := by
        rw [map_nsmul, hp]
        ext i
        simp
      _ = ((2 : ZMod 5) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 5))) *ᵥ v := by
        rw [Matrix.smul_mulVec, Matrix.one_mulVec]
  exact square_two_trace_zero_det_three M matrixSquare

end Cryptopals.SchoofPsi5MatrixIdentity
