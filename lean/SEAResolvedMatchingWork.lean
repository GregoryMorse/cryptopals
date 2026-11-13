import SEAFilteredSelectionWork
import SEAMatchGeneratedCompletion
import SEAMatchHostAgreement

set_option autoImplicit false
set_option Elab.async false

/-! The actual matching branch of resolve: full/aborted two-list attempt,
then reached additional-point tests and guarded singleton selection.
Python's tail-list copy is charged only after a complete matching return. -/
namespace Cryptopals.SEAResolvedMatchingWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion

structure Report where
  result : Except Unit (Option Int)
  counter : Nat
  work : Nat

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) : Report :=
  let matched := SEAMatchGeneratedScanWork.compute csharp p a b first trace base bound observations limit
  match matched.result with
  | .error () => ⟨.error (), matched.counter, matched.work+1⟩
  | .ok none => ⟨.ok none, matched.counter, matched.work+1⟩
  | .ok (some values) =>
      let selected := SEAFilteredSelectionWork.compute csharp p a b limit rest values matched.counter
      ⟨.ok selected.result, selected.counter, matched.work+selected.work+2*rest.length+6⟩

def budget (p : Nat) (trace : Int) (base bound : Nat) (observations : List Observation) (limit pointCount : Nat) : Nat :=
  SEAMatchGeneratedScanWork.budget p trace base bound observations limit+
    SEAFilteredSelectionWork.budget p bound.size limit pointCount+2*pointCount+6

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp p a b first rest trace base bound observations limit).work ≤ budget p trace base bound observations limit rest.length := by
  have matching := SEAMatchGeneratedScanWork.complete_cost csharp p a b aCanonical bCanonical first trace base bound observations limit ready nonempty
  have counted := SEAMatchGeneratedCompletion.counter_bound csharp p a b first trace base bound observations limit ready
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · dsimp only [budget]; omega
  · rename_i values returned
    obtain ⟨length, _, widths⟩ := SEAMatchGeneratedCompletion.returned_properties csharp p a b first trace base bound observations limit ready values returned
    have selected := SEAFilteredSelectionWork.complete_cost csharp p a b limit aCanonical bCanonical rest values
      (SEAMatchGeneratedScanWork.compute csharp p a b first trace base bound observations limit).counter bound.size
      (by omega) counted widths
    dsimp only [budget]
    omega

theorem counter_bound (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) :
    (compute csharp p a b first rest trace base bound observations limit).counter ≤ SEAFilteredSelectionWork.maximum limit rest.length := by
  have counted := SEAMatchGeneratedCompletion.counter_bound csharp p a b first trace base bound observations limit ready
  unfold compute
  dsimp only
  split
  · dsimp only [SEAFilteredSelectionWork.maximum]; nlinarith
  · dsimp only [SEAFilteredSelectionWork.maximum]; nlinarith
  · rename_i values returned
    have length := (SEAMatchGeneratedCompletion.returned_properties csharp p a b first trace base bound observations limit ready values returned).1
    exact (SEAFilteredSelectionWork.counter_bounds csharp p a b limit rest values _ (by omega) counted).2

theorem no_error (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) :
    (compute csharp p a b first rest trace base bound observations limit).result ≠ .error () := by
  have safe := SEAMatchGeneratedScanWork.no_error csharp p a b first trace base bound observations limit basePositive ready canonical
  unfold compute
  dsimp only
  split
  · exact False.elim (safe (by assumption))
  · simp
  · simp

theorem selected_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (first : (curve (a : ZMod p) (b :ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b :ZMod p)).Point) (trace actual : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (basePositive : 0 < base) (ready : PrimeReady observations base)
    (canonical : SEAMatchRestrictionWork.Canonical observations) (retained : ∀ item ∈ observations, Retains actual item)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < base) (baseCorrect : actual % (base : Int)=trace % (base : Int))
    (wide : 2*bound < base*SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).left*
      SEAControllerPrimePartition59.product (SEACrtPreparationProgram.groups observations).right)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound)
    (firstOrder : ((p : Int)+1-actual) • first=0) (orders : ∀ point ∈ rest, ((p : Int)+1-actual) • point=0)
    (selected : Int) (returned : (compute csharp p a b first rest trace base bound observations limit).result=.ok (some selected)) : selected=actual := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · cases returned
  · rename_i values matched
    have member := SEAMatchCompleteCandidates.returned_contains_every_compatible csharp p a b first trace actual base bound observations limit
      basePositive ready canonical retained traceNonnegative traceUnder baseCorrect wide lower upper firstOrder values matched
    exact SEAFilteredSelectionWork.selected_actual csharp p a b limit rest values _ actual selected member orders (Except.ok.inj returned)

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (first : (curve (a : ZMod p) (b : ZMod p)).Point)
    (rest : List (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) :
    ((compute false p a b first rest trace base bound observations limit).result, (compute false p a b first rest trace base bound observations limit).counter)=
      ((compute true p a b first rest trace base bound observations limit).result, (compute true p a b first rest trace base bound observations limit).counter) := by
  have same := SEAMatchHostAgreement.generated_agreement p a b first trace base bound observations limit ready
  have resultsSame := congrArg Prod.fst same
  have countersSame := congrArg Prod.snd same
  dsimp only [SEAMatchHostAgreement.outcome] at resultsSame countersSame
  cases matched : (SEAMatchGeneratedScanWork.compute false p a b first trace base bound observations limit).result with
  | error failure =>
      cases failure
      have other := resultsSame.symm
      simp only [compute, matched, other, countersSame]
  | ok values =>
      cases values with
      | none =>
          have other := resultsSame.symm
          simp only [compute, matched, other, countersSame]
      | some values =>
          have other := resultsSame.symm
          simp only [compute, matched, other, countersSame]
          have filtered := SEAFilteredSelectionWork.host_agreement p a b limit rest values
            (SEAMatchGeneratedScanWork.compute true p a b first trace base bound observations limit).counter
          have results := congrArg Prod.fst filtered
          have counters := congrArg Prod.snd filtered
          dsimp only at results counters
          rw [results, counters]

end Cryptopals.SEAResolvedMatchingWork
