import ProjectiveDeterminantSign
import Mathlib.GroupTheory.Perm.Cycle.Type

set_option autoImplicit false

/-! The full projective cycle count includes fixed points. This is the
parity core of the modular-fiber factor-count restriction. -/
namespace Cryptopals.ProjectiveCycleParity

open Equiv ProjectiveMatrixAction ProjectiveDeterminantSign

def cycleCount {T : Type*} [Fintype T] [DecidableEq T] (sigma : Perm T) : Nat :=
  sigma.cycleType.card + Fintype.card (Function.fixedPoints sigma)

theorem identity_count {T : Type*} [Fintype T] [DecidableEq T] :
    cycleCount (1 : Perm T) = Fintype.card T := by
  simp [cycleCount]

theorem full_cycle_sign {T : Type*} [Fintype T] [DecidableEq T] (sigma : Perm T) :
    Perm.sign sigma = (-1 : ℤˣ) ^ (Fintype.card T + cycleCount sigma) := by
  have cover : sigma.cycleType.sum + Fintype.card (Function.fixedPoints sigma) =
      Fintype.card T := by
    rw [Perm.card_fixedPoints]
    exact Nat.add_sub_of_le sigma.sum_cycleType_le
  have parity : (sigma.cycleType.sum+sigma.cycleType.card)%2 =
      (Fintype.card T+cycleCount sigma)%2 := by
    unfold cycleCount
    omega
  rw [Perm.sign_of_cycleType]
  apply Units.ext
  change (-1 : ℤ)^(sigma.cycleType.sum+sigma.cycleType.card) =
    (-1 : ℤ)^(Fintype.card T+cycleCount sigma)
  conv_lhs => rw [neg_one_pow_eq_pow_mod_two]
  conv_rhs => rw [neg_one_pow_eq_pow_mod_two]
  rw [parity]

theorem even_cardinality_sign {T : Type*} [Fintype T] [DecidableEq T]
    (sigma : Perm T) (even : Even (Fintype.card T)) :
    Perm.sign sigma = (-1 : ℤˣ)^cycleCount sigma := by
  rw [full_cycle_sign,pow_add,even.neg_one_pow,one_mul]

theorem projective_cardinality_even (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) :
    Even (Fintype.card (Option (ZMod p))) := by
  simp only [Fintype.card_option,ZMod.card,Nat.even_iff]
  have odd : p%2=1 := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  omega

theorem projective_cycle_legendre (p : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (g : Matrix.GeneralLinearGroup (Fin 2) (ZMod p)) :
    (-1 : ℤ)^cycleCount (permutationHom g) =
      legendreSym p ((g : Matrix (Fin 2) (Fin 2) (ZMod p)).det.val : ℤ) := by
  have sign := even_cardinality_sign (permutationHom g) (projective_cardinality_even p large)
  have castSign : (Perm.sign (permutationHom g) : ℤ) =
      (-1 : ℤ)^cycleCount (permutationHom g) := congrArg (fun u : ℤˣ => (u : ℤ)) sign
  calc
    (-1 : ℤ)^cycleCount (permutationHom g) = (Perm.sign (permutationHom g) : ℤ) := by
      exact castSign.symm
    _ = _ := determinant_legendre p large g

theorem equivariant_cycle_legendre {T : Type*} [Fintype T] [DecidableEq T]
    (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) (sigma : Perm T)
    (g : Matrix.GeneralLinearGroup (Fin 2) (ZMod p)) (e : T ≃ Option (ZMod p))
    (equivariant : ∀ x, e (sigma x) = permutationHom g (e x)) :
    (-1 : ℤ)^cycleCount sigma =
      legendreSym p ((g : Matrix (Fin 2) (Fin 2) (ZMod p)).det.val : ℤ) := by
  have even : Even (Fintype.card T) := by
    rw [Fintype.card_congr e]
    exact projective_cardinality_even p large
  have sign := even_cardinality_sign sigma even
  have castSign : (Perm.sign sigma : ℤ) = (-1 : ℤ)^cycleCount sigma :=
    congrArg (fun u : ℤˣ => (u : ℤ)) sign
  have conjugate := Perm.sign_eq_sign_of_equiv sigma (permutationHom g) e equivariant
  calc
    (-1 : ℤ)^cycleCount sigma = (Perm.sign sigma : ℤ) := castSign.symm
    _ = (Perm.sign (permutationHom g) : ℤ) := congrArg (fun u : ℤˣ => (u : ℤ)) conjugate
    _ = _ := determinant_legendre p large g

end Cryptopals.ProjectiveCycleParity
