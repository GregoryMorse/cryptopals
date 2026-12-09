import Fault66DirectConstructedTrace
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Every nonterminal prefix of the recursively constructed trace is
followed by the index computed from exactly that prefix. This is a
deterministic fact about the finite source trace. -/
namespace Cryptopals.Fault66ConstructedTraceNext

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

theorem host_trace_next_after_prefix
    (frames : List Nat → SourceFrame)
    (keys : List Nat → Fin (order - 1))
    (outputs : Point × Point → Sample)
    (remaining : Nat) (start seen : List Nat)
    (short : seen.length < remaining)
    (reached : ∃ suffix,
      hostTrace frames keys outputs remaining start = seen ++ suffix) :
    ∃ suffix,
      hostTrace frames keys outputs remaining start =
        (seen ++ [(hostIndex (frames (start ++ seen))
          (keys (start ++ seen)) outputs).val]) ++ suffix := by
  induction seen generalizing remaining start with
  | nil =>
      cases remaining with
      | zero => omega
      | succ previous =>
          let index := hostIndex (frames start) (keys start) outputs
          refine ⟨hostTrace frames keys outputs previous
            (start ++ [index.val]), ?_⟩
          simp [hostTrace, index, List.append_nil]
          have frameEq : frames (start ++ []) = frames start := by simp
          rw [frameEq]
  | cons head rest ih =>
      cases remaining with
      | zero => omega
      | succ previous =>
          let index := hostIndex (frames start) (keys start) outputs
          have path : hostTrace frames keys outputs (previous + 1) start =
              index.val :: hostTrace frames keys outputs previous
                (start ++ [index.val]) := rfl
          obtain ⟨suffix, reachedEq⟩ := reached
          rw [path] at reachedEq
          have headEq : index.val = head := by
            have heads := congrArg List.head? reachedEq
            simpa using heads
          subst head
          have tailEq : hostTrace frames keys outputs previous
              (start ++ [index.val]) = rest ++ suffix := by
            exact (List.cons.inj reachedEq).2
          have shortRest : rest.length < previous := by
            simp only [List.length_cons] at short
            omega
          obtain ⟨later, nextEq⟩ := ih previous
            (start ++ [index.val]) shortRest ⟨suffix, tailEq⟩
          refine ⟨later, ?_⟩
          rw [path, nextEq]
          simp [List.append_assoc]
          have frameEq : frames (start ++ [index.val] ++ rest) =
              frames (start ++ index.val :: rest) := by
            congr 1
            simp [List.append_assoc]
          rw [frameEq]

end Cryptopals.Fault66ConstructedTraceNext
