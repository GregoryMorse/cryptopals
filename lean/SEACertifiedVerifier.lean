import SchoofSourceCRT
import SEAControllerFallback

set_option autoImplicit false

/-! The decisive guards in Python `verify_certified_count` and C#
`VerifyCertifiedCount`. The hosts independently recompute a Schoof residue
for every selected auxiliary prime and compare it with the reported trace.
Candidate-list metadata cannot make a wrong trace pass these checks. -/
namespace Cryptopals.SEACertifiedVerifier

open SchoofSourceCRT
open SEAControllerFallback

def hostSteps (schoof : Int → Int)
    (observations : List Observation) : List Residue :=
  observations.map fun o =>
    { ell := o.ell.toNat, value := (schoof o.ell).toNat }

/-- The observable Python/C# report fields that affect verifier acceptance.
The separate primality and smoothness checks establish the field precondition
for exact Schoof; candidate membership/range checks preserve the report's
SEA provenance but are not needed for cardinality soundness. -/
def hostVerify (p : Nat) (observations : List Observation)
    (selectedPrimes : List Nat) (crossChecks : Nat)
    (schoof : Int → Int) (trace order : Int)
    (reportedModulus : Nat) : Bool :=
  decide (
    observations.map (fun o => o.ell.toNat) = selectedPrimes ∧
    crossChecks = selectedPrimes.length ∧
    trace.natAbs ≤ 2 * p.sqrt + 1 ∧
    order = (p : Int) + 1 - trace ∧
    (∀ o ∈ observations,
      trace % o.ell = schoof o.ell ∧
      schoof o.ell ∈ o.candidates ∧
      ∀ candidate ∈ o.candidates, 0 ≤ candidate ∧ candidate < o.ell) ∧
    reportedModulus =
      (observations.map (fun o => o.ell.toNat)).prod ∧
    2 * (2 * p.sqrt + 2) < reportedModulus)

def verify (p : Nat) (steps : List Residue) (trace order : Int)
    (reportedModulus : Nat) : Bool :=
  decide (
    trace.natAbs ≤ 2 * p.sqrt + 1 ∧
    order = (p : Int) + 1 - trace ∧
    (∀ step ∈ steps, trace % (step.ell : Int) = step.value) ∧
    reportedModulus = (steps.map Residue.ell).prod ∧
    2 * (2 * p.sqrt + 2) < reportedModulus)

private theorem valid_for_checked_trace (actual trace : Int)
    (steps : List Residue) (modulus : Nat)
    (valid : ValidResidues actual steps modulus)
    (checked : ∀ step ∈ steps,
      trace % (step.ell : Int) = step.value) :
    ValidResidues trace steps modulus := by
  induction steps generalizing modulus with
  | nil => trivial
  | cons step rest ih =>
      obtain ⟨prime, coprime, inRange, _, tail⟩ := valid
      refine ⟨prime, coprime, inRange, checked step (by simp), ?_⟩
      apply ih _ tail
      intro item member
      exact checked item (by simp [member])

/-- An accepted independent-Schoof report has the actual cardinality.
The `ValidResidues` premise is supplied by the exact Schoof backend and
the selected prime prefix; Hasse supplies the actual trace bound. The
reported candidate lists play no role in the soundness argument. -/
theorem verified_order_is_actual (p : Nat) (steps : List Residue)
    (actual trace order : Int) (reportedModulus : Nat)
    (valid : ValidResidues actual steps 1)
    (hasse : actual.natAbs ≤ 2 * p.sqrt + 1)
    (accepted : verify p steps trace order reportedModulus = true) :
    order = (p : Int) + 1 - actual := by
  have guards : trace.natAbs ≤ 2 * p.sqrt + 1 ∧
    order = (p : Int) + 1 - trace ∧
    (∀ step ∈ steps, trace % (step.ell : Int) = step.value) ∧
    reportedModulus = (steps.map Residue.ell).prod ∧
    2 * (2 * p.sqrt + 2) < reportedModulus := by
      simpa only [verify, decide_eq_true_eq] using accepted
  obtain ⟨traceBound, orderEq, checked, modulusEq, width⟩ := guards
  have wide : 2 * (2 * p.sqrt + 2) <
      (steps.map Residue.ell).prod := by
    simpa only [modulusEq] using width
  have actualLower : -((2 * p.sqrt + 2 : Nat) : Int) ≤ actual := by omega
  have actualUpper : actual ≤ (2 * p.sqrt + 2 : Nat) := by omega
  have traceLower : -((2 * p.sqrt + 2 : Nat) : Int) ≤ trace := by omega
  have traceUpper : trace ≤ (2 * p.sqrt + 2 : Nat) := by omega
  have actualResult := recover_bounded_trace actual steps
    (2 * p.sqrt + 2) (2 * p.sqrt + 1) valid wide
    actualLower actualUpper hasse
  have traceValid := valid_for_checked_trace actual trace steps 1 valid checked
  have reportedResult := recover_bounded_trace trace steps
    (2 * p.sqrt + 2) (2 * p.sqrt + 1) traceValid wide
    traceLower traceUpper traceBound
  rw [actualResult] at reportedResult
  have exact : trace = actual := (Option.some.inj reportedResult).symm
  simpa only [exact] using orderEq

theorem host_verified_implies_core (p : Nat)
    (observations : List Observation) (selectedPrimes : List Nat)
    (crossChecks : Nat) (schoof : Int → Int)
    (trace order : Int) (reportedModulus : Nat)
    (positive : ∀ o ∈ observations, 0 < o.ell)
    (accepted : hostVerify p observations selectedPrimes crossChecks
      schoof trace order reportedModulus = true) :
    verify p (hostSteps schoof observations) trace order
      reportedModulus = true := by
  have guards :
      observations.map (fun o => o.ell.toNat) = selectedPrimes ∧
      crossChecks = selectedPrimes.length ∧
      trace.natAbs ≤ 2 * p.sqrt + 1 ∧
      order = (p : Int) + 1 - trace ∧
      (∀ o ∈ observations,
        trace % o.ell = schoof o.ell ∧
        schoof o.ell ∈ o.candidates ∧
        ∀ candidate ∈ o.candidates, 0 ≤ candidate ∧ candidate < o.ell) ∧
      reportedModulus =
        (observations.map (fun o => o.ell.toNat)).prod ∧
      2 * (2 * p.sqrt + 2) < reportedModulus := by
    simpa only [hostVerify, decide_eq_true_eq] using accepted
  obtain ⟨_, _, bound, orderEq, checks, modulusEq, width⟩ := guards
  have residues : ∀ step ∈ hostSteps schoof observations,
      trace % (step.ell : Int) = step.value := by
    intro step member
    obtain ⟨o, observed, rfl⟩ := List.mem_map.mp member
    have pos := positive o observed
    have checked := (checks o observed).1
    have nonnegative : 0 ≤ schoof o.ell := by
      rw [← checked]
      exact Int.emod_nonneg _ (ne_of_gt pos)
    simpa only [hostSteps, Int.toNat_of_nonneg (le_of_lt pos),
      Int.toNat_of_nonneg nonnegative] using checked
  have sameModulus :
      (hostSteps schoof observations |>.map Residue.ell).prod =
        (observations.map (fun o => o.ell.toNat)).prod := by
    simp [hostSteps, List.map_map, Function.comp_def]
  change decide (trace.natAbs ≤ 2 * p.sqrt + 1 ∧
    order = (p : Int) + 1 - trace ∧
    (∀ step ∈ hostSteps schoof observations,
      trace % (step.ell : Int) = step.value) ∧
    reportedModulus = (hostSteps schoof observations |>.map Residue.ell).prod ∧
    2 * (2 * p.sqrt + 2) < reportedModulus) = true
  simp only [decide_eq_true_eq]
  exact ⟨bound, orderEq, residues, by simpa only [sameModulus] using modulusEq,
    width⟩

/-- A report that passes the source-shaped independent verifier has the
actual curve order, even if its Elkies/Atkin candidate lists were arbitrary.
The premise `ValidResidues` is precisely the exact-Schoof/prime-prefix
certificate proved separately for the default backend. -/
theorem host_verified_order_is_actual (p : Nat)
    (observations : List Observation) (selectedPrimes : List Nat)
    (crossChecks : Nat) (schoof : Int → Int)
    (actual trace order : Int) (reportedModulus : Nat)
    (positive : ∀ o ∈ observations, 0 < o.ell)
    (valid : ValidResidues actual (hostSteps schoof observations) 1)
    (hasse : actual.natAbs ≤ 2 * p.sqrt + 1)
    (accepted : hostVerify p observations selectedPrimes crossChecks
      schoof trace order reportedModulus = true) :
    order = (p : Int) + 1 - actual := by
  exact verified_order_is_actual p (hostSteps schoof observations)
    actual trace order reportedModulus valid hasse
    (host_verified_implies_core p observations selectedPrimes crossChecks
      schoof trace order reportedModulus positive accepted)

end Cryptopals.SEACertifiedVerifier
