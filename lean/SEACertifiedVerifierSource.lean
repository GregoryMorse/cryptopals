import SEACertifiedVerifier
import SEACertifiedSchoofBridge

set_option autoImplicit false

/-! Discharge the verifier's residue premise with the selected auxiliary
prefix and the exact source-shaped Schoof backend. This is the mathematical
default-route certificate; literal Python/C# execution correspondence is a
separate proof obligation. -/
namespace Cryptopals.SEACertifiedVerifierSource

open QuadraticTwistCount SchoofGeneralFrobenius
open SchoofPrimeSearch SchoofPreparedHost
open SchoofSourceCRT SEAControllerFallback
open SEAControllerExactCompletion
open SEACertifiedSchoofBridge SEACertifiedVerifier

private theorem valid_host_steps_of_ready (actual : Int)
    (schoof : Int → Int) (observations : List Observation)
    (modulus : Nat)
    (ready : PrimeReady observations modulus)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell) :
    ValidResidues actual (hostSteps schoof observations) modulus := by
  induction observations generalizing modulus with
  | nil => trivial
  | cons o rest ih =>
      obtain ⟨positive, prime, coprime, tailReady⟩ := ready
      have headExact := exact o (by simp)
      have nonnegative : 0 ≤ schoof o.ell := by
        rw [← headExact]
        exact Int.emod_nonneg _ (ne_of_gt positive)
      have under : schoof o.ell < o.ell := by
        rw [← headExact]
        exact Int.emod_lt_of_pos _ positive
      have inRange : (schoof o.ell).toNat < o.ell.toNat :=
        (Int.toNat_lt_toNat positive).mpr under
      have castEll : ((o.ell.toNat : Nat) : Int) = o.ell :=
        Int.toNat_of_nonneg (le_of_lt positive)
      have castResidue : (((schoof o.ell).toNat : Nat) : Int) =
          schoof o.ell := Int.toNat_of_nonneg nonnegative
      have residue : actual % ((o.ell.toNat : Nat) : Int) =
          ((schoof o.ell).toNat : Nat) := by
        rw [castEll, headExact, castResidue]
      change Nat.Prime o.ell.toNat ∧
        modulus.Coprime o.ell.toNat ∧
        (schoof o.ell).toNat < o.ell.toNat ∧
        actual % ((o.ell.toNat : Nat) : Int) =
          ((schoof o.ell).toNat : Nat) ∧
        ValidResidues actual (hostSteps schoof rest)
          (modulus * o.ell.toNat)
      refine ⟨prime, coprime, inRange, residue, ?_⟩
      apply ih _ tailReady
      intro item member
      exact exact item (by simp [member])

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

theorem selected_source_host_steps_valid (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (observations : List Observation)
    (selectedPrimes : List Nat) (final : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 =
        some (selectedPrimes, final))
    (samePrefix : observations.map (fun o => o.ell.toNat) =
      selectedPrimes) :
    ValidResidues (actualTrace p a b)
      (hostSteps (sourceResidueInt (K := K) backend p a b largeField)
        observations) 1 := by
  obtain ⟨found, finish, returned, valid, _, _, _⟩ :=
    default_prefix_exists p (2 * p.sqrt + 2)
  have pairEq : (found, finish) = (selectedPrimes, final) :=
    Option.some.inj (returned.symm.trans selected)
  have foundEq : found = selectedPrimes := congrArg Prod.fst pairEq
  have validSelected : ValidPrefix p 2 1 selectedPrimes := by
    simpa [← foundEq] using valid
  have positive : ∀ o ∈ observations, 0 < o.ell := by
    intro o member
    have memberQ : o.ell.toNat ∈ selectedPrimes := by
      rw [← samePrefix]
      exact List.mem_map.mpr ⟨o, member, rfl⟩
    have large := (valid_prefix_member p 2 1 selectedPrimes
      (by decide) validSelected o.ell.toNat memberQ).2.1
    omega
  have ready := primeReady_of_valid_prefix observations p 2 1
    positive (by simpa only [samePrefix] using validSelected)
  apply valid_host_steps_of_ready (actualTrace p a b)
    (sourceResidueInt (K := K) backend p a b largeField)
    observations 1 ready
  intro o member
  have memberQ : o.ell.toNat ∈ selectedPrimes := by
    rw [← samePrefix]
    exact List.mem_map.mpr ⟨o, member, rfl⟩
  obtain ⟨prime, large, distinct⟩ :=
    valid_prefix_member p 2 1 selectedPrimes (by decide)
      validSelected o.ell.toNat memberQ
  have castEll : ((o.ell.toNat : Nat) : Int) = o.ell :=
    Int.toNat_of_nonneg (le_of_lt (positive o member))
  have computed := source_residue_exact (K := K) backend p a b
    largeField o.ell.toNat prime large distinct
  simpa only [sourceResidueInt, castEll] using computed.symm

/-- Every accepted report from the default source-shaped Schoof checker has
the actual number of points. SEA observations are allowed to be arbitrary:
the verifier's independent residue recomputation is decisive. -/
theorem selected_source_host_verification_sound (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (observations : List Observation)
    (selectedPrimes : List Nat) (final crossChecks : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 =
        some (selectedPrimes, final))
    (trace order : Int) (reportedModulus : Nat)
    (accepted : hostVerify p observations selectedPrimes crossChecks
      (sourceResidueInt (K := K) backend p a b largeField)
      trace order reportedModulus = true) :
    order = (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  have guards : observations.map (fun o => o.ell.toNat) =
      selectedPrimes := by
    have h := of_decide_eq_true accepted
    exact h.1
  obtain ⟨found, finish, returned, valid, _, _, _⟩ :=
    default_prefix_exists p (2 * p.sqrt + 2)
  have pairEq : (found, finish) = (selectedPrimes, final) :=
    Option.some.inj (returned.symm.trans selected)
  have foundEq : found = selectedPrimes := congrArg Prod.fst pairEq
  have validSelected : ValidPrefix p 2 1 selectedPrimes := by
    simpa [← foundEq] using valid
  have positive : ∀ o ∈ observations, 0 < o.ell := by
    intro o member
    have memberQ : o.ell.toNat ∈ selectedPrimes := by
      rw [← guards]
      exact List.mem_map.mpr ⟨o, member, rfl⟩
    have large := (valid_prefix_member p 2 1 selectedPrimes
      (by decide) validSelected o.ell.toNat memberQ).2.1
    omega
  have residueCertificate := selected_source_host_steps_valid (K := K)
    backend p a b largeField observations selectedPrimes final selected
    guards
  have hasse := SchoofTraceReduction.hasse_integer_sqrt_bound p
    (actualTrace p a b) (actual_trace_hasse p a b)
  have correct := host_verified_order_is_actual p observations
    selectedPrimes crossChecks
    (sourceResidueInt (K := K) backend p a b largeField)
    (actualTrace p a b) trace order reportedModulus
    positive residueCertificate hasse accepted
  dsimp only [actualTrace] at correct
  omega

end Cryptopals.SEACertifiedVerifierSource
