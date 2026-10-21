import SEACertifiedHostFinish

set_option autoImplicit false

/-! Complete the mathematical model of the default certified SEA host's
`finish` step. The selected prime prefix and independent Schoof checks
recover the actual trace; the Hasse and raw-list guards then return the
actual curve cardinality rather than merely a trace residue. -/
namespace Cryptopals.SEACertifiedHostResult

open SchoofPrimeSearch SchoofPrimeResidue
open SchoofGeneralFrobenius SchoofPreparedHost
open SEAControllerCertifiedObservations SEAControllerExactCompletion
open SEAControllerFallback SchoofSourceCRT QuadraticTwistCount
open SEACertifiedSchoofBridge SEACertifiedHostFinish

/-- The numeric and observation guards of Python `finish` and C# `Finish`.
    Metadata fields are orthogonal to the returned order. -/
def finishOrder (p bound : Nat) (trace : Int)
    (observations : List Observation) : Option Int :=
  if trace.natAbs > bound then none
  else if observations.all (fun o =>
    decide (trace % o.ell ∈ o.candidates)) then
    some ((p : Int) + 1 - trace)
  else none

private theorem all_contains (trace : Int) (observations : List Observation)
    (contains : ∀ o ∈ observations, trace % o.ell ∈ o.candidates) :
    observations.all (fun o =>
      decide (trace % o.ell ∈ o.candidates)) = true := by
  induction observations with
  | nil => rfl
  | cons o rest ih =>
      have head := contains o (by simp)
      have tail : ∀ x ∈ rest, trace % x.ell ∈ x.candidates := by
        intro x member
        exact contains x (by simp [member])
      simp [List.all, head, ih tail]

theorem finishOrder_actual (p bound : Nat) (trace : Int)
    (observations : List Observation)
    (within : trace.natAbs ≤ bound)
    (contains : ∀ o ∈ observations,
      trace % o.ell ∈ o.candidates) :
    finishOrder p bound trace observations =
      some ((p : Int) + 1 - trace) := by
  have guard := all_contains trace observations contains
  simp [finishOrder, Nat.not_lt.mpr within, guard]

/-- A recovered trace goes through the same final guards before the host
    returns an order. An absent trace cannot create an order. -/
def finishRecovered (p bound : Nat) (observations : List Observation)
    (recovered : Option Int) : Option Int :=
  recovered.bind (fun trace => finishOrder p bound trace observations)

theorem finishRecovered_none (p bound : Nat)
    (observations : List Observation) :
    finishRecovered p bound observations none = none := rfl

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

/-- The default certified SEA source model returns the actual number of
    points for arbitrary proposed Elkies/Atkin candidate lists, including
    incorrect and empty lists. The argument uses the independently proved
    Schoof residues and selected-prefix CRT; literal Python/C# execution
    refinement remains a separate obligation. -/
theorem certified_source_finishes_with_actual_order
    (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (candidates : Nat → List Int)
    (selectedPrimes : List Nat) (final : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 =
        some (selectedPrimes, final)) :
    let schoof := sourceResidueInt (K := K) backend p a b largeField
    let observed := observationsFromPrimes candidates selectedPrimes
    finishRecovered p (2 * p.sqrt + 1)
      (refineAll schoof (certifyAll schoof observed))
      (recover (sourceResidues schoof (certifyAll schoof observed))
        (2 * p.sqrt + 2) (2 * p.sqrt + 2)) =
      some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  dsimp only
  have recovered := certified_arbitrary_candidates_recover_actual
    (K := K) backend p a b largeField candidates selectedPrimes final selected
  have guard := selected_source_finish_guard (K := K) backend p a b
    largeField candidates selectedPrimes final selected
  have hasse := actual_trace_hasse p a b
  have within := SchoofTraceReduction.hasse_integer_sqrt_bound p
    (actualTrace p a b) hasse
  rw [recovered]
  simp only [finishRecovered, Option.bind_some]
  rw [finishOrder_actual p (2 * p.sqrt + 1)
    (actualTrace p a b) _ within guard]
  simp [actualTrace]

end Cryptopals.SEACertifiedHostResult
