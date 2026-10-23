import SEAAtkinCandidateScan

set_option autoImplicit false

/-! Atkin's candidate set preserves both quadratic-twist trace signs.
The proof retains every proper-suborder test, not just the final power. -/
namespace Cryptopals.SEAAtkinTraceSign59

open Matrix SEAAtkinCompanion SEAAtkinOrder SEAAtkinCandidateScan

theorem scalar_power_neg_iff {F : Type*} [Field F]
    (A : Matrix (Fin 2) (Fin 2) F) (n : Nat) :
    (∃ scalar : F, scalar ≠ 0 ∧ (-A)^n=scalar • 1) ↔
      ∃ scalar : F, scalar ≠ 0 ∧ A^n=scalar • 1 := by
  let c : F := (-1)^n
  have cNZ : c ≠ 0 := pow_ne_zero n (neg_ne_zero.mpr one_ne_zero)
  have power : (-A)^n=c • A^n := by
    simpa only [neg_one_smul] using (smul_pow (-1 : F) A n)
  constructor
  · rintro ⟨scalar,nonzero,equal⟩
    refine ⟨c⁻¹*scalar,mul_ne_zero (inv_ne_zero cNZ) nonzero,?_⟩
    have scaled := congrArg (fun M : Matrix (Fin 2) (Fin 2) F => c⁻¹ • M) equal
    rw [power,smul_smul,inv_mul_cancel₀ cNZ,one_smul,smul_smul] at scaled
    exact scaled
  · rintro ⟨scalar,nonzero,equal⟩
    exact ⟨c*scalar,mul_ne_zero cNZ nonzero,by rw [power,equal,smul_smul]⟩

theorem companion_neg_scalar_power_iff {F : Type*} [Field F]
    (trace determinant : F) (n : Nat) :
    (∃ scalar : F, scalar ≠ 0 ∧ (companion (-trace) determinant)^n=scalar • 1) ↔
      ∃ scalar : F, scalar ≠ 0 ∧ (companion trace determinant)^n=scalar • 1 := by
  let C := matrix (1:F) 0 0 (-1)
  have unit : IsUnit C := by
    apply (Matrix.isUnit_iff_isUnit_det _).mpr
    simp [C,matrix,Matrix.det_fin_two]
  have intertwines : companion (-trace) determinant*C=C*(-companion trace determinant) := by
    ext i j
    fin_cases i <;> fin_cases j <;>
      simp [C,matrix,companion,Matrix.mul_apply,Fin.sum_univ_two]
  have equivalent :
      (∃ scalar : F, scalar ≠ 0 ∧ (companion (-trace) determinant)^n=scalar • 1) ↔
        ∃ scalar : F, scalar ≠ 0 ∧ (-companion trace determinant)^n=scalar • 1 := by
    apply exists_congr
    intro scalar
    exact and_congr_right fun _ => scalar_power_transport _ _ C unit intertwines n scalar
  exact equivalent.trans (scalar_power_neg_iff _ n)

theorem companion_prime_divisor_test_neg_iff {F : Type*} [Field F]
    (trace determinant : F) (n : Nat) :
    PrimeDivisorTest (companion (-trace) determinant) n ↔
      PrimeDivisorTest (companion trace determinant) n := by
  simp only [PrimeDivisorTest,companion_neg_scalar_power_iff]

theorem neg_mem_candidates_iff (ell : Nat) [Fact (Nat.Prime ell)]
    (trace determinant : ZMod ell) (order : Nat) :
    -trace ∈ candidates ell determinant order ↔ trace ∈ candidates ell determinant order := by
  rw [mem_candidates_iff,mem_candidates_iff]
  simp only [neg_sq,companion_prime_divisor_test_neg_iff]

end Cryptopals.SEAAtkinTraceSign59
