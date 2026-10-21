import SEAEtaTraceDescent
import Mathlib.Tactic

/-! Prime-level coset arithmetic for identifying the explicit SEA Newton
conjugates with the abstract Γ₀-to-level-one trace. -/
namespace Cryptopals.SEAEtaPrimeCosets

open scoped MatrixGroups

def ordinaryRep (r : ℤ) : SL(2, ℤ) :=
  (ModularGroup.S * ModularGroup.T ^ r)⁻¹

theorem ordinaryRep_top_left (r : ℤ) : ordinaryRep r 0 0 = r := by
  simp [ordinaryRep, Matrix.SpecialLinearGroup.coe_inv,
    Matrix.SpecialLinearGroup.coe_mul, ModularGroup.coe_S,
    ModularGroup.coe_T_zpow]

theorem ordinaryRep_bottom_left (r : ℤ) : ordinaryRep r 1 0 = -1 := by
  simp [ordinaryRep, Matrix.SpecialLinearGroup.coe_inv,
    Matrix.SpecialLinearGroup.coe_mul, ModularGroup.coe_S,
    ModularGroup.coe_T_zpow]

theorem ST_lower_left (r : ℤ) (A : SL(2, ℤ)) :
    ((ModularGroup.S * ModularGroup.T ^ r) * A) 1 0 =
      A 0 0 + r * A 1 0 := by
  simp [Matrix.SpecialLinearGroup.coe_mul, ModularGroup.coe_S,
    ModularGroup.coe_T_zpow, Matrix.vecMul, Matrix.vecHead, Matrix.vecTail]

/-- Every right coset of `Γ₀(ell)` has one of the proposed representatives:
the identity if the lower-left entry vanishes modulo `ell`, and otherwise
`(S T^r)⁻¹` for the unique residue `r = -a/c`. -/
theorem prime_coset_cover (ell : ℕ) (prime : Nat.Prime ell)
    (A : SL(2, ℤ)) :
    A ∈ CongruenceSubgroup.Gamma0 ell ∨
      ∃ r : ℕ, r < ell ∧
        (ordinaryRep (r : ℤ))⁻¹ * A ∈ CongruenceSubgroup.Gamma0 ell := by
  have : Fact (Nat.Prime ell) := ⟨prime⟩
  have : NeZero ell := ⟨prime.ne_zero⟩
  by_cases hc : (A 1 0 : ZMod ell) = 0
  · exact Or.inl (CongruenceSubgroup.Gamma0_mem.mpr hc)
  · right
    let residue : ZMod ell := -(A 0 0 : ZMod ell) / (A 1 0 : ZMod ell)
    refine ⟨residue.val, ZMod.val_lt residue, ?_⟩
    rw [CongruenceSubgroup.Gamma0_mem]
    simp only [ordinaryRep, inv_inv]
    rw [ST_lower_left]
    simp only [Int.cast_add, Int.cast_mul, Int.cast_natCast]
    rw [ZMod.natCast_zmod_val]
    dsimp [residue]
    field_simp [hc]
    ring

theorem ordinary_reps_distinct (ell : ℕ) (r s : ℕ)
    (hr : r < ell) (hs : s < ell)
    (sameCoset : (ordinaryRep (r : ℤ))⁻¹ * ordinaryRep (s : ℤ) ∈
      CongruenceSubgroup.Gamma0 ell) : r = s := by
  have lower :
      ((ordinaryRep (r : ℤ))⁻¹ * ordinaryRep (s : ℤ)) 1 0 =
        (s : ℤ) - r := by
    have repInv : (ordinaryRep (r : ℤ))⁻¹ =
        ModularGroup.S * ModularGroup.T ^ (r : ℤ) := by
      simp [ordinaryRep]
    rw [repInv]
    rw [ST_lower_left, ordinaryRep_top_left, ordinaryRep_bottom_left]
    ring
  have reduced : ((s : ℕ) : ZMod ell) = ((r : ℕ) : ZMod ell) := by
    have zero := CongruenceSubgroup.Gamma0_mem.mp sameCoset
    rw [lower] at zero
    simpa only [Int.cast_sub, Int.cast_natCast, sub_eq_zero] using zero
  have values := congrArg ZMod.val reduced
  simpa only [ZMod.val_natCast_of_lt hs, ZMod.val_natCast_of_lt hr] using values.symm

theorem ordinary_rep_not_gamma0 (ell : ℕ) (prime : Nat.Prime ell)
    (r : ℤ) : ordinaryRep r ∉ CongruenceSubgroup.Gamma0 ell := by
  have : Fact (Nat.Prime ell) := ⟨prime⟩
  intro member
  have reduced := CongruenceSubgroup.Gamma0_mem.mp member
  rw [ordinaryRep_bottom_left] at reduced
  norm_num at reduced

theorem prime_coset_cover_quotient (ell : ℕ) (prime : Nat.Prime ell)
    (q : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) :
    q = ⟦(1 : SL(2, ℤ))⟧ ∨
      ∃ r : ℕ, r < ell ∧ q = ⟦ordinaryRep (r : ℤ)⟧ := by
  induction q using Quotient.inductionOn with
  | h A =>
    rcases prime_coset_cover ell prime A with member | ⟨r, hr, member⟩
    · left
      apply Quotient.sound
      apply QuotientGroup.leftRel_apply.mpr
      simpa using (CongruenceSubgroup.Gamma0 ell).inv_mem member
    · right
      refine ⟨r, hr, ?_⟩
      symm
      exact Quotient.sound (QuotientGroup.leftRel_apply.mpr member)

theorem quotient_ordinary_reps_distinct (ell : ℕ) (r s : ℕ)
    (hr : r < ell) (hs : s < ell)
    (same : (⟦ordinaryRep (r : ℤ)⟧ :
      SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) =
      ⟦ordinaryRep (s : ℤ)⟧) : r = s := by
  exact ordinary_reps_distinct ell r s hr hs
    (QuotientGroup.leftRel_apply.mp (Quotient.exact same))

theorem quotient_identity_ne_ordinary (ell : ℕ) (prime : Nat.Prime ell)
    (r : ℕ) :
    (⟦(1 : SL(2, ℤ))⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) ≠
      ⟦ordinaryRep (r : ℤ)⟧ := by
  intro same
  have member : ordinaryRep (r : ℤ) ∈ CongruenceSubgroup.Gamma0 ell := by
    simpa only [inv_one, one_mul] using
      (QuotientGroup.leftRel_apply.mp (Quotient.exact same))
  exact ordinary_rep_not_gamma0 ell prime r member

def proposedCoset (ell : ℕ) : Option (Fin ell) →
    SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell
  | none => ⟦(1 : SL(2, ℤ))⟧
  | some r => ⟦ordinaryRep (r.val : ℤ)⟧

theorem proposed_coset_surjective (ell : ℕ) (prime : Nat.Prime ell) :
    Function.Surjective (proposedCoset ell) := by
  intro q
  rcases prime_coset_cover_quotient ell prime q with identity | ⟨r, hr, ordinary⟩
  · exact ⟨none, identity.symm⟩
  · exact ⟨some ⟨r, hr⟩, ordinary.symm⟩

theorem proposed_coset_injective (ell : ℕ) (prime : Nat.Prime ell) :
    Function.Injective (proposedCoset ell) := by
  intro x y same
  cases x with
  | none =>
    cases y with
    | none => rfl
    | some s =>
      exact False.elim ((quotient_identity_ne_ordinary ell prime s.val) same)
  | some r =>
    cases y with
    | none =>
      exact False.elim ((quotient_identity_ne_ordinary ell prime r.val) same.symm)
    | some s =>
      congr 1
      apply Fin.ext
      exact quotient_ordinary_reps_distinct ell r.val s.val r.isLt s.isLt same

noncomputable def primeCosetEquiv (ell : ℕ) (prime : Nat.Prime ell) :
    Option (Fin ell) ≃ SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell :=
  Equiv.ofBijective (proposedCoset ell)
    ⟨proposed_coset_injective ell prime, proposed_coset_surjective ell prime⟩

theorem prime_coset_card (ell : ℕ) (prime : Nat.Prime ell) :
    Nat.card (SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) = ell + 1 := by
  calc
    _ = Nat.card (Option (Fin ell)) := Nat.card_congr (primeCosetEquiv ell prime).symm
    _ = ell + 1 := by simp

end Cryptopals.SEAEtaPrimeCosets
