import PaddingPublicTerminalController47

set_option autoImplicit false

namespace Cryptopals.PaddingPublicEarlyController47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingPublicCandidateReadout47
open PaddingPublicIntervalReadout47 ModularArithmetic

structure EarlyReport where
  state : State
  answer : Option Int
  calls : Nat
  powers : Nat
deriving DecidableEq, Repr

/-- Check the public ciphertext as soon as the represented population is
    at most three. The interval sum is checked before candidate expansion.
    Other branches follow the existing selector with one shared query fuel. -/
def runPublic (oracle : Int → Bool) (modulus exponent ciphertext : Nat)
    (b : Int) (state : State) (fuel : Nat) : EarlyReport :=
  match readout state.intervals with
  | some value => ⟨state, some value, 0, 0⟩
  | none =>
      if intervalTotal state.intervals ≤ 3 then
        let checked := checkedReadout modulus exponent ciphertext
          (intervalCandidateList modulus state.intervals)
        ⟨state, checked.1.map (fun value => (value.val : Int)), 0, checked.2⟩
      else
        match fuel with
        | 0 => ⟨state, none, 0, 0⟩
        | budget + 1 =>
            let selection := choose oracle modulus b state (budget + 1)
            match selection.answer with
            | none => ⟨state, none, selection.calls, 0⟩
            | some hit =>
                if _positive : 0 < hit then
                  if _progress : 0 < selection.calls then
                    let step := selectedStep modulus b state selection hit
                    let later := runPublic oracle modulus exponent ciphertext b
                      (nextState state step) (budget + 1 - selection.calls)
                    {later with calls := selection.calls + later.calls}
                  else ⟨state, none, selection.calls, 0⟩
                else ⟨state, none, selection.calls, 0⟩
termination_by fuel
decreasing_by
  dsimp [selection] at _progress
  omega

/-- The two-value plateau family is discharged before any oracle query. -/
theorem small_stops_without_queries (oracle : Int → Bool)
    (modulus exponent ciphertext : Nat) (b : Int)
    (state : State) (fuel : Nat)
    (unresolved : readout state.intervals = none)
    (small : intervalTotal state.intervals ≤ 3) :
    (runPublic oracle modulus exponent ciphertext b state fuel).calls = 0 := by
  rw [runPublic.eq_def, unresolved]
  simp [small]

theorem run_public_calls_le (oracle : Int → Bool)
    (modulus exponent ciphertext : Nat) (b : Int)
    (state : State) (fuel : Nat) :
    (runPublic oracle modulus exponent ciphertext b state fuel).calls ≤ fuel := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
        rw [runPublic.eq_def, read]
        simp
    | none =>
        by_cases small : intervalTotal state.intervals ≤ 3
        · rw [runPublic.eq_def, read]
          simp [small]
        · cases fuel with
          | zero =>
              rw [runPublic.eq_def, read]
              simp [small]
          | succ budget =>
              have chosen := (choose_spec oracle modulus b state (budget + 1)).1
              cases observed : (choose oracle modulus b state (budget + 1)).answer with
              | none =>
                  rw [runPublic.eq_def, read]
                  simp only [small, ↓reduceIte, observed]
                  exact chosen
              | some hit =>
                  by_cases positive : 0 < hit
                  · have progress :=
                      ((choose_spec oracle modulus b state (budget + 1)).2.2.2
                        hit observed).2.2
                    have later := ih
                      (budget + 1 - (choose oracle modulus b state
                        (budget + 1)).calls) (by omega)
                      (nextState state (selectedStep modulus b state
                        (choose oracle modulus b state (budget + 1)) hit))
                    rw [runPublic.eq_def, read]
                    simp only [small, ↓reduceIte, observed,
                      dite_eq_left positive, dite_eq_left progress]
                    omega
                  · rw [runPublic.eq_def, read]
                    simp only [small, ↓reduceIte, observed,
                      dite_eq_right positive]
                    exact chosen

theorem run_public_powers_le_three (oracle : Int → Bool)
    (modulus exponent ciphertext : Nat) (b : Int)
    (state : State) (fuel : Nat) :
    (runPublic oracle modulus exponent ciphertext b state fuel).powers ≤ 3 := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
        rw [runPublic.eq_def, read]
        simp
    | none =>
        by_cases small : intervalTotal state.intervals ≤ 3
        · have checked := checked_readout_cost modulus exponent ciphertext
            (intervalCandidateList modulus state.intervals)
          have shortened := canonical_values_length_le modulus
            (intervalValuesAll state.intervals)
          have length := interval_values_length state.intervals
          have atMostThree :
              (intervalCandidateList modulus state.intervals).length ≤ 3 := by
            change (canonicalValues modulus
              (intervalValuesAll state.intervals)).length ≤ 3
            omega
          rw [runPublic.eq_def, read]
          simp only [small, ↓reduceIte]
          exact le_trans checked atMostThree
        · cases fuel with
          | zero =>
              rw [runPublic.eq_def, read]
              simp [small]
          | succ budget =>
              cases observed : (choose oracle modulus b state (budget + 1)).answer with
              | none =>
                  rw [runPublic.eq_def, read]
                  simp [small, observed]
              | some hit =>
                  by_cases positive : 0 < hit
                  · by_cases progress :
                        0 < (choose oracle modulus b state (budget + 1)).calls
                    · have later := ih
                        (budget + 1 - (choose oracle modulus b state
                          (budget + 1)).calls) (by omega)
                        (nextState state (selectedStep modulus b state
                          (choose oracle modulus b state (budget + 1)) hit))
                      rw [runPublic.eq_def, read]
                      simpa [small, observed, positive, progress] using later
                    · rw [runPublic.eq_def, read]
                      simp [small, observed, positive, progress]
                  · rw [runPublic.eq_def, read]
                    simp [small, observed, positive]

/-- Every returned value is the original canonical plaintext. This includes
    the early public check and every ordinary selector branch. -/
theorem run_public_sound (p q exponent inverseExponent : Nat)
    (b : Int) (oracle : Int → Bool)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (actual : Fin (p * q))
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b) :
    ∀ (state : State) (fuel : Nat), StateDomain b state →
      ContainsAny state.intervals (actual.val : Int) →
      ∀ value, (runPublic oracle (p * q) exponent
        (powMod actual.val exponent (p * q)) b state fuel).answer = some value →
        value = (actual.val : Int) := by
  intro state fuel domain inside value found
  have positiveModulus : 0 < (p * q : Int) := by
    have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
    exact_mod_cast positive
  induction fuel using Nat.strongRecOn generalizing state value with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some returned =>
        have singleton := readout_some state.intervals returned read
        obtain ⟨interval, member, contains⟩ := inside
        rw [singleton] at member
        have same : interval = (returned, returned) := by
          simpa only [List.mem_singleton] using member
        subst interval
        have actualEqual : (actual.val : Int) = returned := by
          unfold Contains at contains
          omega
        rw [runPublic.eq_def, read] at found
        have valueEqual : returned = value := Option.some.inj found
        omega
    | none =>
        by_cases small : intervalTotal state.intervals ≤ 3
        · have checked := three_value_interval_readout p q exponent
            inverseExponent b state.intervals hp hq different
            exponentPositive inversePositive key positiveB domain.1
            small actual inside
          rw [runPublic.eq_def, read] at found
          simp only [small, ↓reduceIte] at found
          rw [checked.1] at found
          have valueEqual := Option.some.inj found
          simpa using valueEqual.symm
        · cases fuel with
          | zero =>
              rw [runPublic.eq_def, read] at found
              simp [small] at found
          | succ budget =>
              cases observed : (choose oracle (p * q : Nat) b state
                  (budget + 1)).answer with
              | none =>
                  rw [runPublic.eq_def, read] at found
                  simp only [Nat.cast_mul] at observed
                  simp [small, observed] at found
              | some hit =>
                  by_cases positive : 0 < hit
                  · have hitDetail :=
                      ((choose_spec oracle (p * q : Nat) b state
                        (budget + 1)).2.2.2 hit observed)
                    have progress := hitDetail.2.2
                    have newDomain := selected_step_domain (p * q : Nat) b
                      state (choose oracle (p * q : Nat) b state (budget + 1))
                      hit domain positive
                    have accepted : PrefixAccepted
                        ((actual.val : Int) * hit) (p * q : Nat) b :=
                      (honest hit).mp hitDetail.2.1
                    have newInside : ContainsAny
                        (nextState state (selectedStep (p * q : Nat) b state
                          (choose oracle (p * q : Nat) b state
                            (budget + 1)) hit)).intervals
                        (actual.val : Int) := by
                      change ContainsAny
                        (PaddingOracleHostMerge.refine state.intervals hit
                          (p * q : Nat) b) (actual.val : Int)
                      rw [PaddingOracleHostMerge.refine_exact]
                      exact (candidate_after_iff state.intervals hit
                        (p * q : Nat) b (actual.val : Int) positive
                        positiveModulus (by omega) positiveB width).mpr
                        ⟨inside, accepted⟩
                    rw [runPublic.eq_def, read] at found
                    simp only [small, ↓reduceIte, observed,
                      dite_eq_left positive, dite_eq_left progress] at found
                    exact ih (budget + 1 -
                      (choose oracle (p * q : Nat) b state
                        (budget + 1)).calls) (by omega)
                      (nextState state (selectedStep (p * q : Nat) b state
                        (choose oracle (p * q : Nat) b state
                          (budget + 1)) hit)) newDomain newInside value found
                  · rw [runPublic.eq_def, read] at found
                    simp only [Nat.cast_mul] at observed
                    simp [small, observed, positive] at found

theorem small_recovers_without_queries (p q exponent inverseExponent : Nat)
    (b : Int) (state : State) (fuel : Nat) (oracle : Int → Bool)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (domain : StateDomain b state) (actual : Fin (p * q))
    (inside : ContainsAny state.intervals (actual.val : Int))
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b)
    (small : intervalTotal state.intervals ≤ 3) :
    (runPublic oracle (p * q) exponent
      (powMod actual.val exponent (p * q)) b state fuel).answer =
        some (actual.val : Int) ∧
    (runPublic oracle (p * q) exponent
      (powMod actual.val exponent (p * q)) b state fuel).calls = 0 ∧
    (runPublic oracle (p * q) exponent
      (powMod actual.val exponent (p * q)) b state fuel).powers ≤ 3 := by
  have powerBound := run_public_powers_le_three oracle (p * q) exponent
    (powMod actual.val exponent (p * q)) b state fuel
  cases read : readout state.intervals with
  | none =>
      have checked := three_value_interval_readout p q exponent inverseExponent b
        state.intervals hp hq different exponentPositive inversePositive key
        positiveB domain.1 small actual inside
      refine ⟨?_, ?_, powerBound⟩
      · rw [runPublic.eq_def, read]
        simp only [small, ↓reduceIte, checked.1, Option.map_some]
      · rw [runPublic.eq_def, read]
        simp [small]
  | some value =>
      have found : (runPublic oracle (p * q) exponent
          (powMod actual.val exponent (p * q)) b state fuel).answer =
          some value := by
        rw [runPublic.eq_def, read]
      have correct := run_public_sound p q exponent inverseExponent b oracle
        hp hq different exponentPositive inversePositive key positiveB width
        actual honest state fuel domain inside value found
      refine ⟨?_, ?_, powerBound⟩
      · simpa [correct] using found
      · rw [runPublic.eq_def, read]

/-- On an honest reachable state, the early public check cannot return none.
    All other no-result exits have consumed the entire supplied query fuel. -/
theorem run_public_absent_exhausts (p q exponent inverseExponent : Nat)
    (b : Int) (oracle : Int → Bool)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (actual : Fin (p * q))
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b) :
    ∀ (state : State) (fuel : Nat), StateDomain b state →
      ContainsAny state.intervals (actual.val : Int) →
      (runPublic oracle (p * q) exponent
        (powMod actual.val exponent (p * q)) b state fuel).answer = none →
      (runPublic oracle (p * q) exponent
        (powMod actual.val exponent (p * q)) b state fuel).calls = fuel := by
  have positiveModulus : 0 < (p * q : Int) := by
    exact_mod_cast Nat.mul_pos hp.pos hq.pos
  intro state fuel domain inside absent
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
        rw [runPublic.eq_def, read] at absent
        cases absent
    | none =>
        by_cases small : intervalTotal state.intervals ≤ 3
        · have recovered := (small_recovers_without_queries p q exponent
            inverseExponent b state fuel oracle hp hq different
            exponentPositive inversePositive key positiveB width domain
            actual inside honest small).1
          rw [recovered] at absent
          cases absent
        · cases fuel with
          | zero =>
              rw [runPublic.eq_def, read]
              simp [small]
          | succ budget =>
              have selected := choose_spec oracle (p * q : Nat) b state (budget + 1)
              have geometry := choice_geometry oracle (p * q : Nat) b state
                (budget + 1) positiveB positiveModulus domain
                (containing_nonempty state.intervals (actual.val : Int) inside)
              cases observed : (choose oracle (p * q : Nat) b state
                  (budget + 1)).answer with
              | none =>
                  have exhausted := choice_absent_or_geometry oracle
                    (p * q : Nat) b state (budget + 1) observed
                  have count : (choose oracle (p * q : Nat) b state
                      (budget + 1)).calls = budget + 1 := by
                    rcases exhausted with count | failed
                    · exact count
                    · rw [geometry.1] at failed
                      contradiction
                  rw [runPublic.eq_def, read]
                  simp only [small, ↓reduceIte, observed]
                  exact count
              | some hit =>
                  have positive := choice_positive oracle (p * q : Nat) b
                    state (budget + 1) hit positiveB positiveModulus domain observed
                  have detail := selected.2.2.2 hit observed
                  have nextDomain := selected_step_domain (p * q : Nat) b state
                    (choose oracle (p * q : Nat) b state (budget + 1)) hit
                    domain positive
                  have nextInside : ContainsAny
                      (nextState state (selectedStep (p * q : Nat) b state
                        (choose oracle (p * q : Nat) b state
                          (budget + 1)) hit)).intervals (actual.val : Int) := by
                    change ContainsAny (PaddingOracleHostMerge.refine
                      state.intervals hit (p * q : Nat) b) (actual.val : Int)
                    rw [PaddingOracleHostMerge.refine_exact]
                    exact (candidate_after_iff state.intervals hit
                      (p * q : Nat) b (actual.val : Int) positive
                      positiveModulus (by omega) positiveB width).mpr
                      ⟨inside, (honest hit).mp detail.2.1⟩
                  rw [runPublic.eq_def, read] at absent ⊢
                  simp only [small, ↓reduceIte, observed] at absent ⊢
                  rw [dite_eq_left positive, dite_eq_left detail.2.2] at absent ⊢
                  have later := ih
                    (budget + 1 - (choose oracle (p * q : Nat) b state
                      (budget + 1)).calls) (by omega)
                    (nextState state (selectedStep (p * q : Nat) b state
                      (choose oracle (p * q : Nat) b state (budget + 1)) hit))
                    nextDomain nextInside absent
                  change (choose oracle (p * q : Nat) b state
                    (budget + 1)).calls + _ = budget + 1
                  have within := selected.1
                  omega

end Cryptopals.PaddingPublicEarlyController47
