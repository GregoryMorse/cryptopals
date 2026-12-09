import PaddingPublicEarlyController47

set_option autoImplicit false

namespace Cryptopals.PaddingPublicEarlyInvariant47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingPublicEarlyController47

/-- Every final state of the early-stop controller still represents the
    original value. The statement covers returns, fuel exhaustion and every
    selector stop branch. -/
theorem run_public_domain_and_retained (oracle : Int → Bool)
    (message : Int) (modulus exponent ciphertext : Nat) (b : Int)
    (state : State) (fuel : Nat)
    (messageNonnegative : 0 ≤ message)
    (positiveModulus : 0 < (modulus : Int)) (positiveB : 0 < b)
    (width : 3 * b ≤ (modulus : Int))
    (domain : StateDomain b state)
    (inside : ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) (modulus : Int) b) :
    StateDomain b (runPublic oracle modulus exponent ciphertext b state fuel).state ∧
      ContainsAny
        (runPublic oracle modulus exponent ciphertext b state fuel).state.intervals
        message := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
        rw [runPublic.eq_def, read]
        exact ⟨domain, inside⟩
    | none =>
        by_cases small : PaddingPublicIntervalReadout47.intervalTotal
            state.intervals ≤ 3
        · rw [runPublic.eq_def, read]
          simp only [small, ↓reduceIte]
          exact ⟨domain, inside⟩
        · cases fuel with
          | zero =>
              rw [runPublic.eq_def, read]
              simp only [small, ↓reduceIte]
              exact ⟨domain, inside⟩
          | succ budget =>
              cases observed : (choose oracle modulus b state
                  (budget + 1)).answer with
              | none =>
                  rw [runPublic.eq_def, read]
                  simp only [small, ↓reduceIte, observed]
                  exact ⟨domain, inside⟩
              | some hit =>
                  by_cases positive : 0 < hit
                  · have hitDetail :=
                      ((choose_spec oracle modulus b state
                        (budget + 1)).2.2.2 hit observed)
                    have progress := hitDetail.2.2
                    have newDomain := selected_step_domain modulus b state
                      (choose oracle modulus b state (budget + 1)) hit domain positive
                    have accepted : PrefixAccepted (message * hit) modulus b :=
                      (honest hit).mp hitDetail.2.1
                    have newInside : ContainsAny
                        (nextState state (selectedStep modulus b state
                          (choose oracle modulus b state
                            (budget + 1)) hit)).intervals message := by
                      change ContainsAny
                        (PaddingOracleHostMerge.refine state.intervals hit modulus b)
                        message
                      rw [PaddingOracleHostMerge.refine_exact]
                      exact (candidate_after_iff state.intervals hit modulus b
                        message positive positiveModulus messageNonnegative
                        positiveB width).mpr ⟨inside, accepted⟩
                    have later := ih
                      (budget + 1 - (choose oracle modulus b state
                        (budget + 1)).calls) (by omega)
                      (nextState state (selectedStep modulus b state
                        (choose oracle modulus b state
                          (budget + 1)) hit)) newDomain newInside
                    rw [runPublic.eq_def, read]
                    simpa [small, observed, positive, progress] using later
                  · rw [runPublic.eq_def, read]
                    simp only [small, ↓reduceIte, observed,
                      dite_eq_right positive]
                    exact ⟨domain, inside⟩

end Cryptopals.PaddingPublicEarlyInvariant47
