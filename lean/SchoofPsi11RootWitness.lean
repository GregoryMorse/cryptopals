import SchoofPsi11Count
import SchoofPsi11RootBridge

/-! A nonzero polynomial of degree below 60 cannot vanish at all 60
    geometric roots of the published eleventh-division polynomial. -/
namespace Cryptopals.SchoofPsi11RootWitness

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem exists_root_with_nonzero_evaluation
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod field) K]
    (value : Polynomial (ZMod field))
    (nonzero : value ≠ 0) (short : value.natDegree < 60) :
    ∃ x : K, x ∈ (W.preΨ (11 : ℤ)).rootSet K ∧
      value.eval₂ (algebraMap (ZMod field) K) x ≠ 0 := by
  classical
  by_contra none
  push Not at none
  have included : (W.preΨ (11 : ℤ)).rootSet K ⊆
      value.rootSet K := by
    intro x root
    exact (Polynomial.mem_rootSet_of_ne nonzero).mpr (none x root)
  have lower : Fintype.card ((W.preΨ (11 : ℤ)).rootSet K) ≤
      Fintype.card (value.rootSet K) := by
    rw [Polynomial.rootSet_def] at included
    simpa [Polynomial.rootSet_def] using Finset.card_le_card included
  have upper : Fintype.card (value.rootSet K) ≤
      value.natDegree := by
    simpa [Set.ncard_coe_finset] using value.ncard_rootSet_le K
  have exact := Cryptopals.SchoofPsi11Count.published_base_psi11_roots_card
    (K := K)
  rw [exact] at lower
  omega

end Cryptopals.SchoofPsi11RootWitness
