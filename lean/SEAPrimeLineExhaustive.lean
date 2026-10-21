import SEAPrimeCyclicSubgroups
import Mathlib.Tactic

/-! Every additive subgroup of prime order in `(ZMod ell)^2` is one of the
projective scalar lines. This closes the finite torsion-fiber exhaustiveness
step without assuming that the subgroup is a `ZMod ell` submodule. -/
namespace Cryptopals.SEAPrimeLineExhaustive

open SEAPrimeCyclicSubgroups

theorem line_le_of_mem (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (H : AddSubgroup (ZMod ell × ZMod ell))
    (x y : ZMod ell) (h : (x, y) ∈ H) : lineSubgroup x y ≤ H := by
  rintro p ⟨t, rfl⟩
  have hn : t.val • (x, y) ∈ H := H.nsmul_mem h t.val
  have scalar (z : ZMod ell) : t * z = t.val • z := by
    calc
      t * z = (t.val : ZMod ell) * z := by rw [ZMod.natCast_zmod_val]
      _ = (t.val : ZMod ell) • z := by simp only [smul_eq_mul]
      _ = t.val • z := Nat.cast_smul_eq_nsmul (ZMod ell) t.val z
  convert hn using 1
  simp only [Prod.smul_mk, scalar]

/-- Prime-order additive subgroups are precisely projective lines: any
nonzero point generates an entire scalar line of the same cardinality. -/
theorem prime_card_subgroup_is_line (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)]
    (H : AddSubgroup (ZMod ell × ZMod ell))
    (card : Nat.card H = ell) : IsProjectiveLine H := by
  have nontrivial : Nontrivial H := Finite.one_lt_card_iff_nontrivial.mp (by
    rw [card]
    exact (Fact.out : Nat.Prime ell).one_lt)
  letI := nontrivial
  obtain ⟨p, hp⟩ : ∃ p : H, p ≠ 0 := exists_ne 0
  have nonzero : p.1.1 ≠ 0 ∨ p.1.2 ≠ 0 := by
    by_contra h
    push Not at h
    apply hp
    apply Subtype.ext
    exact Prod.ext h.1 h.2
  have le : lineSubgroup p.1.1 p.1.2 ≤ H :=
    line_le_of_mem ell H p.1.1 p.1.2 p.2
  have equal : lineSubgroup p.1.1 p.1.2 = H :=
    AddSubgroup.eq_of_le_of_card_ge le (by
      rw [card, prime_line_subgroup_card ell p.1.1 p.1.2 nonzero])
  exact ⟨p.1.1, p.1.2, nonzero, equal.symm⟩

end Cryptopals.SEAPrimeLineExhaustive
