import BiasedLllRowScan62
import FiniteRetrySelection62

set_option autoImplicit false
set_option Elab.async false

/-! Conditional finite-source failure theorem for the initialized LLL and
all-row scanner. The bad event is exactly absence of the signed vector from
all output rows; its count for an actual source law remains an open premise. -/
namespace Cryptopals.BiasedLllFiniteFailure62

open BiasedFlatEmbedding62 (rowBasis flattenLinear)

def outputBasis {n : Nat} {Ω : Type*} (scale q : Int)
    (t u : Ω → Fin n → Int) (nonzeroScale : scale ≠ 0)
    (nonzeroModulus : q ≠ 0) (sample : Ω) :
    Fin (n + 2) → Fin (n + 2) → Int :=
  (LllCompleteReduction62.reduceIndependent (rowBasis scale q (t sample) (u sample))
    (BiasedLllIndependence62.row_basis_independent scale q (t sample) (u sample)
      nonzeroScale nonzeroModulus)).state.basis

def runSample {n : Nat} {Ω : Type*} (scale q : Int)
    (t u : Ω → Fin n → Int) (nonzeroScale : scale ≠ 0)
    (nonzeroModulus : q ≠ 0) (publicCheck : Int → Bool) (sample : Ω) : Option Int :=
  LllFiniteRowScan62.firstVerified q
    (outputBasis scale q t u nonzeroScale nonzeroModulus sample) publicCheck

noncomputable def badSamples {n : Nat} {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (scale q d : Int) (t u bias : Ω → Fin n → Int)
    (nonzeroScale : scale ≠ 0) (nonzeroModulus : q ≠ 0) : Finset Ω := by
  classical
  exact Finset.univ.filter fun sample => ¬∃ row,
    outputBasis scale q t u nonzeroScale nonzeroModulus sample row =
      flattenLinear (fun i => -(bias sample i * scale), -d, q) ∨
    outputBasis scale q t u nonzeroScale nonzeroModulus sample row =
      -flattenLinear (fun i => -(bias sample i * scale), -d, q)

theorem run_sound {n : Nat} {Ω : Type*} (scale q d : Int)
    (t u : Ω → Fin n → Int) (nonzeroScale : scale ≠ 0)
    (nonzeroModulus : q ≠ 0) (publicCheck : Int → Bool)
    (unique : ∀ candidate, publicCheck candidate = true → candidate = d)
    (sample : Ω) (candidate : Int)
    (found : runSample scale q t u nonzeroScale nonzeroModulus publicCheck sample =
      some candidate) : candidate = d := by
  exact unique candidate (LllFiniteRowScan62.first_verified_sound q candidate
    (outputBasis scale q t u nonzeroScale nonzeroModulus sample) publicCheck found)

theorem run_complete_outside_bad {n : Nat} {Ω : Type*} [Fintype Ω] [DecidableEq Ω]
    (scale q d : Int) (t u bias : Ω → Fin n → Int)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (lower : 0 ≤ d) (upper : d < q)
    (publicCheck : Int → Bool) (accepted : publicCheck d = true)
    (unique : ∀ candidate, publicCheck candidate = true → candidate = d)
    (sample : Ω)
    (outside : sample ∉ badSamples scale q d t u bias nonzeroScale
      (ne_of_gt positiveModulus)) :
    runSample scale q t u nonzeroScale (ne_of_gt positiveModulus)
      publicCheck sample = some d := by
  have exposure : ∃ row,
      outputBasis scale q t u nonzeroScale (ne_of_gt positiveModulus) sample row =
        flattenLinear (fun i => -(bias sample i * scale), -d, q) ∨
      outputBasis scale q t u nonzeroScale (ne_of_gt positiveModulus) sample row =
        -flattenLinear (fun i => -(bias sample i * scale), -d, q) := by
    by_contra absent
    apply outside
    unfold badSamples
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ sample, absent⟩
  exact BiasedLllRowScan62.computed_row_scan_recovers scale q d
    (t sample) (u sample) (bias sample) nonzeroScale positiveModulus
    lower upper publicCheck accepted unique exposure

theorem two_run_failure_probability {n : Nat} {Ω : Type*}
    [Fintype Ω] [DecidableEq Ω] [Nonempty Ω]
    (scale q d : Int) (t u bias : Ω → Fin n → Int)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (sameModulus : q = ConcreteBiasedECDSA62.q)
    (lower : 0 ≤ d) (upper : d < q)
    (publicCheck : Int → Bool) (accepted : publicCheck d = true)
    (unique : ∀ candidate, publicCheck candidate = true → candidate = d)
    (oneTrial : (badSamples scale q d t u bias nonzeroScale
      (ne_of_gt positiveModulus)).card * q.toNat ≤
      Fintype.card Ω) :
    ((FiniteRetrySelection62.failedPairs
      (runSample scale q t u nonzeroScale (ne_of_gt positiveModulus) publicCheck)
      d).card : Rat) / (Fintype.card (Ω × Ω) : Rat) ≤
      (1 : Rat) / 2 ^ 128 := by
  have concreteOneTrial : (badSamples scale q d t u bias nonzeroScale
      (ne_of_gt positiveModulus)).card * ConcreteBiasedECDSA62.q.toNat ≤
      Fintype.card Ω := by simpa only [← sameModulus] using oneTrial
  exact FiniteRetrySelection62.finite_failure_probability
    (runSample scale q t u nonzeroScale (ne_of_gt positiveModulus) publicCheck)
    d (badSamples scale q d t u bias nonzeroScale (ne_of_gt positiveModulus))
    (fun sample candidate found => run_sound scale q d t u nonzeroScale
      (ne_of_gt positiveModulus) publicCheck unique sample candidate found)
    (fun sample outside => run_complete_outside_bad scale q d t u bias
      nonzeroScale positiveModulus lower upper publicCheck accepted unique sample outside)
    concreteOneTrial

end Cryptopals.BiasedLllFiniteFailure62
