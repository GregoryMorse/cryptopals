import SubgroupCrt57

set_option autoImplicit false

/-! Complete solution-set semantics for the manual generalized CRT algorithm.
No primality, pairwise-coprimality, probability or cryptographic assumptions
occur here. Residues may be negative and moduli may share factors. -/
namespace Cryptopals.GeneralizedCrtCorrectness

open SubgroupCrt57

def Satisfies (value : Int) (inputs : List Congruence) : Prop :=
  ∀ input ∈ inputs, value ≡ input.1 [ZMOD (input.2 : Int)]

def PositiveModuli (inputs : List Congruence) : Prop :=
  ∀ input ∈ inputs, 0 < input.2

theorem step_sound (x residue output : Int) (m n period : Nat)
    (canonical : Canonical (x, m)) (positive : 0 < n)
    (returned : step (x, m) (residue, n) = some (output, period)) :
    period = m.lcm n ∧ Canonical (output, period) ∧
      output ≡ x [ZMOD (m : Int)] ∧ output ≡ residue [ZMOD (n : Int)] := by
  have compatible : (residue - x) % (m.gcd n : Int) = 0 := by
    by_contra conflict
    have absent := step_rejects_conflict x residue m n conflict
    rw [returned] at absent
    cases absent
  obtain ⟨computed, found, valid, old, fresh⟩ :=
    step_succeeds_of_compatible x residue m n canonical positive compatible
  rw [returned] at found
  have same := Option.some.inj found
  have values := Prod.mk.inj same
  rcases values with ⟨rfl, rfl⟩
  exact ⟨rfl, valid, old, fresh⟩

theorem fold_sound (inputs : List Congruence) (x output : Int) (m period : Nat)
    (canonical : Canonical (x, m)) (positive : PositiveModuli inputs)
    (returned : fold inputs (x, m) = some (output, period)) :
    period = periodFrom inputs m ∧ Canonical (output, period) ∧
      output ≡ x [ZMOD (m : Int)] ∧ Satisfies output inputs := by
  induction inputs generalizing x m with
  | nil =>
      have same : (x, m) = (output, period) := Option.some.inj returned
      cases same
      exact ⟨rfl, canonical, Int.ModEq.refl _, by simp [Satisfies]⟩
  | cons input rest ih =>
      cases next : step (x, m) input with
      | none => simp [fold, next] at returned
      | some state =>
          obtain ⟨nextValue, nextPeriod⟩ := state
          have stepResult := step_sound x input.1 nextValue m input.2 nextPeriod
            canonical (positive input (by simp)) next
          have later : fold rest (nextValue, nextPeriod) = some (output, period) := by
            rw [fold, next] at returned
            exact returned
          have result := ih nextValue nextPeriod stepResult.2.1
            (fun value member => positive value (by simp [member])) later
          have oldDivides : (m : Int) ∣ (nextPeriod : Int) := by
            rw [stepResult.1]
            exact_mod_cast Nat.dvd_lcm_left m input.2
          have newDivides : (input.2 : Int) ∣ (nextPeriod : Int) := by
            rw [stepResult.1]
            exact_mod_cast Nat.dvd_lcm_right m input.2
          refine ⟨?_, result.2.1, (result.2.2.1.of_dvd oldDivides).trans stepResult.2.2.1, ?_⟩
          · simpa only [periodFrom, stepResult.1] using result.1
          · intro value member
            rcases List.mem_cons.mp member with rfl | member
            · exact (result.2.2.1.of_dvd newDivides).trans stepResult.2.2.2
            · exact result.2.2.2 value member

theorem run_sound (inputs : List Congruence) (output : Int) (period : Nat)
    (positive : PositiveModuli inputs)
    (returned : run inputs = some (output, period)) :
    inputs ≠ [] ∧ period = periodFrom inputs 1 ∧
      Canonical (output, period) ∧ Satisfies output inputs := by
  have nonempty : inputs ≠ [] := by
    intro empty
    simp [empty, run_empty] at returned
  have folded : fold inputs (0, 1) = some (output, period) := by
    simpa only [run, ite_eq_right nonempty] using returned
  have result := fold_sound inputs 0 output 1 period (by decide) positive folded
  exact ⟨nonempty, result.1, result.2.1, result.2.2.2⟩

theorem run_some_iff (inputs : List Congruence) (output : Int) (period : Nat)
    (nonempty : inputs ≠ []) (positive : PositiveModuli inputs) :
    run inputs = some (output, period) ↔
      period = periodFrom inputs 1 ∧ Canonical (output, period) ∧ Satisfies output inputs := by
  constructor
  · intro returned
    exact (run_sound inputs output period positive returned).2
  · rintro ⟨periodEq, canonical, satisfies⟩
    have computed := run_recovers_actual output inputs nonempty
      (fun value member => ⟨positive value member, satisfies value member⟩)
    rw [← periodEq, Int.emod_eq_of_lt canonical.2.1 canonical.2.2] at computed
    exact computed

theorem run_none_iff_unsatisfiable (inputs : List Congruence)
    (nonempty : inputs ≠ []) (positive : PositiveModuli inputs) :
    run inputs = none ↔ ¬ ∃ value : Int, Satisfies value inputs := by
  constructor
  · rintro absent ⟨value, satisfies⟩
    have computed := run_recovers_actual value inputs nonempty
      (fun input member => ⟨positive input member, satisfies input member⟩)
    rw [absent] at computed
    cases computed
  · intro impossible
    cases computed : run inputs with
    | none => rfl
    | some state =>
        exact False.elim (impossible ⟨state.1,
          (run_sound inputs state.1 state.2 positive computed).2.2.2⟩)

theorem input_modulus_divides_period (inputs : List Congruence) (initial : Nat)
    (input : Congruence) (member : input ∈ inputs) : input.2 ∣ periodFrom inputs initial := by
  induction inputs generalizing initial with
  | nil => simp at member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with rfl | later
      · have initialDivides : ∀ (remaining : List Congruence) (period : Nat),
            period ∣ periodFrom remaining period := by
          intro remaining period
          induction remaining generalizing period with
          | nil => exact dvd_refl _
          | cons next tail step =>
              exact (Nat.dvd_lcm_left period next.2).trans (step _)
        exact (Nat.dvd_lcm_right initial input.2).trans (initialDivides rest _)
      · exact ih (initial.lcm head.2) later

theorem solution_set (inputs : List Congruence) (output value : Int) (period : Nat)
    (positive : PositiveModuli inputs)
    (returned : run inputs = some (output, period)) :
    Satisfies value inputs ↔ value ≡ output [ZMOD (period : Int)] := by
  have sound := run_sound inputs output period positive returned
  constructor
  · intro satisfies
    have computed := run_recovers_actual value inputs sound.1
      (fun input member => ⟨positive input member, satisfies input member⟩)
    rw [← sound.2.1, returned] at computed
    have residues := congrArg Prod.fst (Option.some.inj computed)
    change output = value % (period : Int) at residues
    change value % (period : Int) = output % (period : Int)
    rw [← residues, Int.emod_eq_of_lt sound.2.2.1.2.1 sound.2.2.1.2.2]
  · intro equivalent input member
    have divides : (input.2 : Int) ∣ (period : Int) := by
      rw [sound.2.1]
      exact_mod_cast input_modulus_divides_period inputs 1 input member
    exact (equivalent.of_dvd divides).trans (sound.2.2.2 input member)

theorem unique_canonical_solution (inputs : List Congruence) (output value : Int)
    (period : Nat) (positive : PositiveModuli inputs)
    (returned : run inputs = some (output, period)) (candidate : Canonical (value, period))
    (satisfies : Satisfies value inputs) : value = output := by
  have canonical := (run_sound inputs output period positive returned).2.2.1
  have equivalent := (solution_set inputs output value period positive returned).mp satisfies
  have residues := equivalent.eq
  simpa only [Int.emod_eq_of_lt candidate.2.1 candidate.2.2,
    Int.emod_eq_of_lt canonical.2.1 canonical.2.2] using residues

end Cryptopals.GeneralizedCrtCorrectness
