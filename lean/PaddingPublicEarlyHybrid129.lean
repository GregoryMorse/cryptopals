import PaddingPublicEarlyInvariant47
import PaddingAdaptiveResumeJoin129

set_option autoImplicit false

namespace Cryptopals.PaddingPublicEarlyHybrid129

open PaddingIntervals PaddingOracleHistory PaddingSourceController
open PaddingPublicEarlyController47 PaddingPublicEarlyInvariant47
open PaddingCandidateDescent47 PaddingSampledIntervals47
open PaddingSampledResume129 PaddingSource129 PaddingSecurityBudget47
open ModularArithmetic

/-- The early public check with the 130-allocation replay source. This larger
    source budget permits a separate 2^-129 allocation to factor selection. -/
def earlyHybridReadout129 (oracle : Int → Bool) (p q exponent : Nat)
    (ciphertext : Nat) (b : Int) (space fuel : Nat)
    (words : SourceWords129 (p * q) space) : Option Int :=
  let result := runPublic oracle (p * q) exponent ciphertext b
    (initialState b 0) fuel
  match result.answer with
  | some value => some value
  | none =>
      ((replay oracle (p * q : Nat) b
        (sourceObservations129 (p * q) space words) result.state.intervals).head?).map
        Prod.fst

theorem early_hybrid_query_caps129 (oracle : Int → Bool)
    (p q exponent ciphertext : Nat) (b : Int) (space fuel : Nat)
    (words : SourceWords129 (p * q) space) :
    (runPublic oracle (p * q) exponent ciphertext b
      (initialState b 0) fuel).calls ≤ fuel ∧
    (runPublic oracle (p * q) exponent ciphertext b
      (initialState b 0) fuel).powers ≤ 3 ∧
    (sourceObservations129 (p * q) space words).length =
      recoveryTrialsFor 130 (p * q) := by
  exact ⟨run_public_calls_le oracle (p * q) exponent ciphertext b
    (initialState b 0) fuel,
    run_public_powers_le_three oracle (p * q) exponent ciphertext b
      (initialState b 0) fuel,
    by simp [sourceObservations129]⟩

theorem good_stream_early_hybrid_recovers129
    (p q exponent inverseExponent : Nat) (b : Int) (space fuel : Nat)
    (actual : Fin (p * q))
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (initial : 2 * b ≤ (actual.val : Int) ∧ (actual.val : Int) < 3 * b)
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b)
    (words : SourceWords129 (p * q) space)
    (good : words ∉ badStreams129 (actual.val : Int) b (p * q) space) :
    earlyHybridReadout129 oracle p q exponent
      (powMod actual.val exponent (p * q)) b space fuel words =
        some (actual.val : Int) := by
  classical
  have positiveModulus : 0 < (p * q : Int) := by
    have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
    exact_mod_cast positive
  have firstDomain := initial_state_domain b 0 positiveB
  have firstInside : ContainsAny (initialState b 0).intervals
      (actual.val : Int) := by
    change ContainsAny [(2 * b, 3 * b - 1)] (actual.val : Int)
    refine ⟨(2 * b, 3 * b - 1), by simp, ?_⟩
    unfold Contains
    omega
  have invariant := run_public_domain_and_retained oracle (actual.val : Int)
    (p * q) exponent (powMod actual.val exponent (p * q)) b
    (initialState b 0) fuel (by omega) positiveModulus positiveB width
    firstDomain firstInside honest
  cases answer : (runPublic oracle (p * q) exponent
      (powMod actual.val exponent (p * q)) b (initialState b 0) fuel).answer with
  | some value =>
      have correct := run_public_sound p q exponent inverseExponent b oracle
        hp hq different exponentPositive inversePositive key positiveB width
        actual honest (initialState b 0) fuel firstDomain firstInside value answer
      simp [earlyHybridReadout129, answer, correct]
  | none =>
      have retained : (actual.val : Int) ∈ candidates b
          (runPublic oracle (p * q) exponent
            (powMod actual.val exponent (p * q)) b
            (initialState b 0) fuel).state.intervals := by
        apply Finset.mem_filter.mpr
        constructor
        · apply Finset.mem_Ico.mpr
          exact ⟨initial.1, initial.2⟩
        · exact invariant.2
      have head := good_stream_resume_head129 (actual.val : Int) b
        (p * q) space positiveB width
        (runPublic oracle (p * q) exponent
          (powMod actual.val exponent (p * q)) b
          (initialState b 0) fuel).state.intervals
        invariant.1.1 retained oracle honest words good
      simp only [Nat.cast_mul] at head
      simp [earlyHybridReadout129, answer, head]

noncomputable def earlyHybridFailure129 (p q exponent : Nat) (b : Int)
    (actual : Fin (p * q)) (oracle : Int → Bool) (space fuel : Nat) :
    Finset (SourceWords129 (p * q) space) := by
  classical
  exact Finset.univ.filter (fun words =>
    earlyHybridReadout129 oracle p q exponent
      (powMod actual.val exponent (p * q)) b space fuel words ≠
        some (actual.val : Int))

theorem early_hybrid_failure_count_129
    (p q exponent inverseExponent : Nat) (inverse b : Int)
    (space fuel : Nat) (actual : Fin (p * q))
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (p * q : Nat))
    (byteWidth : (p * q : Int) < 65536 * b)
    (initial : 2 * b ≤ (actual.val : Int) ∧ (actual.val : Int) < 3 * b)
    (inverseLaw : ((actual.val : Int) * inverse) % (p * q : Nat) = 1)
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (oracle : Int → Bool)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b) :
    (earlyHybridFailure129 p q exponent b actual oracle space fuel).card *
      2 ^ 129 ≤ space ^ (recoveryTrialsFor 130 (p * q) *
        samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) := by
  classical
  have subset : earlyHybridFailure129 p q exponent b actual oracle space fuel ⊆
      badStreams129 (actual.val : Int) b (p * q) space := by
    intro words member
    by_contra good
    exact (Finset.mem_filter.mp member).2
      (good_stream_early_hybrid_recovers129 p q exponent inverseExponent b
        space fuel actual hp hq different exponentPositive inversePositive key
        (by omega) (by omega) initial oracle honest words good)
  calc
    (earlyHybridFailure129 p q exponent b actual oracle space fuel).card *
        2 ^ 129 ≤
        (badStreams129 (actual.val : Int) b (p * q) space).card * 2 ^ 129 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ space ^ (recoveryTrialsFor 130 (p * q) *
          samplerAttemptsFor 130 (recoveryTrialsFor 130 (p * q))) :=
      source_bad_count_129 (actual.val : Int) inverse b (p * q) space
        largeB even wide byteWidth
        ⟨by omega, by have bound := actual.isLt; omega⟩ inverseLaw within half

end Cryptopals.PaddingPublicEarlyHybrid129
