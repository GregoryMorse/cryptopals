import FiniteRetrySelection62

set_option autoImplicit false
set_option Elab.async false

/-! A source-shaped first-success selector over independent finite draws.
With 128 attempts, a one-run bad fraction at most one half suffices for
the total wrong-or-missing probability bound 2^-128. The exposure bound
is an explicit premise, not inferred from LLL reducedness. -/
namespace Cryptopals.FiniteRetryMany62

def choose {Ω : Type*} (run : Ω → Option Int) :
    (attempts : Nat) → (Fin attempts → Ω) → Option Int
  | 0, _ => none
  | attempts + 1, tape =>
      match run (tape 0) with
      | some candidate => some candidate
      | none => choose run attempts (fun index => tape index.succ)

theorem correct_of_good {Ω : Type*} (run : Ω → Option Int)
    (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target)
    (attempts : Nat) (tape : Fin attempts → Ω)
    (good : ∃ index, tape index ∉ bad) :
    choose run attempts tape = some target := by
  induction attempts with
  | zero =>
      obtain ⟨index, _⟩ := good
      exact index.elim0
  | succ attempts ih =>
      cases first : run (tape 0) with
      | some candidate =>
          have equal := sound (tape 0) candidate first
          simp [choose, first, equal]
      | none =>
          have tailGood : ∃ index : Fin attempts,
              tape index.succ ∉ bad := by
            obtain ⟨index, outside⟩ := good
            cases index using Fin.cases with
            | zero =>
                have accepted := complete (tape 0) outside
                simp [first] at accepted
            | succ index => exact ⟨index, outside⟩
          have tailResult := ih (fun index => tape index.succ) tailGood
          simpa [choose, first] using tailResult

noncomputable def failed {Ω : Type*} [Fintype Ω]
    (run : Ω → Option Int) (target : Int) (attempts : Nat) :
    Finset (Fin attempts → Ω) := by
  classical
  exact Finset.univ.filter fun tape => choose run attempts tape ≠ some target

noncomputable def allBad {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (bad : Finset Ω) (attempts : Nat) : Finset (Fin attempts → Ω) := by
  classical
  exact Finset.univ.filter fun tape => ∀ index, tape index ∈ bad

theorem failed_subset_allBad {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (run : Ω → Option Int) (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target)
    (attempts : Nat) :
    failed run target attempts ⊆ allBad bad attempts := by
  intro tape failure
  have wrong := (Finset.mem_filter.mp failure).2
  apply Finset.mem_filter.mpr
  refine ⟨Finset.mem_univ _, ?_⟩
  intro index
  by_contra outside
  exact wrong (correct_of_good run target bad sound complete attempts tape
    ⟨index, outside⟩)

noncomputable def allBadEquiv {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (bad : Finset Ω) (attempts : Nat) :
    {tape : Fin attempts → Ω // ∀ index, tape index ∈ bad} ≃
      (Fin attempts → {sample : Ω // sample ∈ bad}) := by
  classical
  exact {
    toFun := fun tape index => ⟨tape.val index, tape.property index⟩
    invFun := fun tape => ⟨fun index => (tape index).val,
      fun index => (tape index).property⟩
    left_inv := fun _ => rfl
    right_inv := fun _ => rfl }

theorem allBad_card {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (bad : Finset Ω) (attempts : Nat) :
    (allBad bad attempts).card = bad.card ^ attempts := by
  classical
  calc
    (allBad bad attempts).card =
        Fintype.card {tape : Fin attempts → Ω // ∀ index, tape index ∈ bad} := by
          simp only [Fintype.card_subtype]
          rfl
    _ = Fintype.card (Fin attempts → {sample : Ω // sample ∈ bad}) :=
      Fintype.card_congr (allBadEquiv bad attempts)
    _ = bad.card ^ attempts := by simp

theorem failure_probability_128 {Ω : Type*}
    [Fintype Ω] [DecidableEq Ω] [Nonempty Ω]
    (run : Ω → Option Int) (target : Int) (bad : Finset Ω)
    (sound : ∀ sample candidate, run sample = some candidate → candidate = target)
    (complete : ∀ sample, sample ∉ bad → run sample = some target)
    (half : 2 * bad.card ≤ Fintype.card Ω) :
    ((failed run target 128).card : Rat) /
        (Fintype.card (Fin 128 → Ω) : Rat) ≤
      (1 : Rat) / 2 ^ 128 := by
  have subset := failed_subset_allBad run target bad sound complete 128
  have failedCount : (failed run target 128).card ≤ bad.card ^ 128 :=
    (Finset.card_le_card subset).trans (allBad_card bad 128).le
  have power := Nat.pow_le_pow_left half 128
  have countBound :
      (failed run target 128).card * 2 ^ 128 ≤
        Fintype.card (Fin 128 → Ω) := by
    rw [Fintype.card_fun, Fintype.card_fin]
    calc
      (failed run target 128).card * 2 ^ 128 ≤
          bad.card ^ 128 * 2 ^ 128 := Nat.mul_le_mul_right _ failedCount
      _ = (2 * bad.card) ^ 128 := by rw [Nat.mul_pow]; ac_rfl
      _ ≤ (Fintype.card Ω) ^ 128 := power
  have positiveDenominator :
      (0 : Rat) < (Fintype.card (Fin 128 → Ω) : Rat) := by
    exact_mod_cast Fintype.card_pos
  have positivePower : (0 : Rat) < 2 ^ 128 := by positivity
  have countRat :
      ((failed run target 128).card : Rat) * (2 : Rat) ^ 128 ≤
        (Fintype.card (Fin 128 → Ω) : Rat) := by
    exact_mod_cast countBound
  apply (div_le_div_iff₀ positiveDenominator positivePower).mpr
  simpa only [one_mul] using countRat

end Cryptopals.FiniteRetryMany62
