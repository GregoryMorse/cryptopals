import FiniteFieldScalingSign
import ProjectiveMatrixAction

set_option autoImplicit false

/-! The sign of every genuine GL2 projective permutation is the
quadratic character of its determinant. All matrix types are included. -/
namespace Cryptopals.ProjectiveDeterminantSign

open Matrix ProjectiveMatrixAction

noncomputable def signHom {F : Type*} [Field F] [Fintype F] [DecidableEq F] :
    GL (Fin 2) F →* ℤˣ := Equiv.Perm.sign.comp permutationHom

theorem option_sign {T : Type*} [Fintype T] [DecidableEq T] (sigma : Equiv.Perm T) :
    Equiv.Perm.sign (Equiv.optionCongr sigma) = Equiv.Perm.sign sigma := by
  let e : Option T ≃ T ⊕ PUnit.{1} := Equiv.optionEquivSumPUnit T
  have conjugate : e.permCongr (Equiv.optionCongr sigma) =
      Equiv.sumCongr sigma (Equiv.refl PUnit.{1}) := by
    apply Equiv.ext
    intro x
    cases x <;> rfl
  have transport := Equiv.Perm.sign_permCongr e (Equiv.optionCongr sigma)
  rw [conjugate,Equiv.Perm.sign_sumCongr] at transport
  rw [Equiv.Perm.sign_refl,mul_one] at transport
  exact transport.symm

theorem odd_power_sign (n : Nat) (odd : Odd n) (u : ℤˣ) (power : u^n=1) : u=1 := by
  rcases Int.units_eq_one_or u with equal | equal
  · exact equal
  · rw [equal,odd.neg_one_pow] at power
    exact False.elim ((by decide : (-1 : ℤˣ) ≠ 1) power)

theorem upper_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) (t : ZMod p) :
    signHom (upper t) = 1 := by
  have odd := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
  apply odd_power_sign p odd
  rw [← map_pow,upper_pow]
  simp [nsmul_eq_mul]

theorem lower_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) (t : ZMod p) :
    signHom (lower t) = 1 := by
  have odd := (Fact.out : Nat.Prime p).odd_of_ne_two (by omega)
  apply odd_power_sign p odd
  rw [← map_pow,lower_pow]
  simp [nsmul_eq_mul]

theorem rotate_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) :
    signHom (rotate (F := ZMod p)) = 1 := by
  simp [rotate,map_mul,upper_sign p large,lower_sign p large]

theorem square_factor_character {F : Type*} [Field F] [Fintype F] [DecidableEq F]
    (a d : F) (nonzero : d≠0) : quadraticChar F (a/d) = quadraticChar F (a*d) := by
  have scaled : (a/d)*d^2=a*d := by field_simp
  calc
    quadraticChar F (a/d) = quadraticChar F (a/d)*quadraticChar F (d^2) := by
      rw [quadraticChar_sq_one' nonzero,mul_one]
    _ = quadraticChar F ((a/d)*d^2) := (map_mul _ _ _).symm
    _ = quadraticChar F (a*d) := congrArg _ scaled

theorem diagonal_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (a d : ZMod p) (ha : a≠0) (hd : d≠0) :
    (signHom (diagonal a d ha hd) : ℤ) = quadraticChar (ZMod p) (a*d) := by
  have equal : permutation (diagonal a d ha hd) =
      Equiv.optionCongr (Equiv.mulLeft₀ (a/d) (div_ne_zero ha hd)) := by
    apply Equiv.ext
    intro r
    cases r with
    | none => exact diagonal_none a d ha hd
    | some r => exact diagonal_some a d r ha hd
  change (Equiv.Perm.sign (permutation (diagonal a d ha hd)) : ℤ) = _
  rw [equal,option_sign,FiniteFieldScalingSign.multiplication_sign_legendre p large]
  have character : legendreSym p ((a/d).val : ℤ) = quadraticChar (ZMod p) (a/d) := by
    simp [legendreSym]
  rw [character]
  exact square_factor_character a d hd

theorem nonzero_pivot_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (g : GL (Fin 2) (ZMod p)) (pivot : g 0 0≠0) :
    (signHom g : ℤ) = quadraticChar (ZMod p) (g : Matrix (Fin 2) (Fin 2) (ZMod p)).det := by
  have reduce : g 0 0*((g : Matrix (Fin 2) (Fin 2) (ZMod p)).det/g 0 0) =
      (g : Matrix (Fin 2) (Fin 2) (ZMod p)).det := by field_simp [pivot]
  conv_lhs => rw [gaussian g pivot]
  simp only [map_mul,lower_sign p large,upper_sign p large,one_mul,mul_one]
  simpa only [reduce] using diagonal_sign p large (g 0 0)
    ((g : Matrix (Fin 2) (Fin 2) (ZMod p)).det/g 0 0) pivot
      (div_ne_zero (GeneralLinearGroup.det_ne_zero g) pivot)

theorem determinant_sign (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (g : GL (Fin 2) (ZMod p)) :
    (signHom g : ℤ) = quadraticChar (ZMod p) (g : Matrix (Fin 2) (Fin 2) (ZMod p)).det := by
  by_cases pivot : g 0 0=0
  · have result := nonzero_pivot_sign p large (rotate (F := ZMod p)*g) (zero_pivot_rotation g pivot)
    have signs : signHom (rotate (F := ZMod p)*g)=signHom g := by
      rw [map_mul,rotate_sign p large,one_mul]
    have determinants : ((rotate (F := ZMod p)*g : GL (Fin 2) (ZMod p)) :
        Matrix (Fin 2) (Fin 2) (ZMod p)).det = (g : Matrix (Fin 2) (Fin 2) (ZMod p)).det := by
      rw [Units.val_mul,Matrix.det_mul,rotate_det,one_mul]
    rw [signs,determinants] at result
    exact result
  · exact nonzero_pivot_sign p large g pivot

theorem determinant_legendre (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (g : GL (Fin 2) (ZMod p)) :
    (Equiv.Perm.sign (permutationHom g) : ℤ) =
      legendreSym p ((g : Matrix (Fin 2) (Fin 2) (ZMod p)).det.val : ℤ) := by
  simpa only [signHom,MonoidHom.comp_apply,legendreSym,Int.cast_natCast,ZMod.natCast_zmod_val]
    using determinant_sign p large g

end Cryptopals.ProjectiveDeterminantSign
