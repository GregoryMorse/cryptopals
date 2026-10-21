import SEAElkiesSignedScanConcrete

set_option autoImplicit false

/-! The source loop appends a positive and a negative scalar, in that
order, at each half-kernel point and returns the sole match if there is
exactly one. This module proves the list/selection part independently
of the elliptic-curve arithmetic. -/
namespace Cryptopals.SEAElkiesSignedScanLoop

open SEAElkiesSignedScan

def candidateOrder (d : Nat) : List (Fin d × Bool) :=
  (List.finRange d).product [true, false]

theorem candidateOrder_nodup (d : Nat) :
    (candidateOrder d).Nodup := by
  exact (List.nodup_finRange d).product (by decide)

theorem candidateOrder_mem {d : Nat} (candidate : Fin d × Bool) :
    candidate ∈ candidateOrder d := by
  rcases candidate with ⟨i, sign⟩
  cases sign <;> simp [candidateOrder]

def sourceMatches (d : Nat) (compare : Fin d × Bool → Bool) : List Nat :=
  ((candidateOrder d).filter compare).map (signedScalar d)

def sourceResult (d : Nat) (compare : Fin d × Bool → Bool) : Option Nat :=
  match sourceMatches d compare with
  | [scalar] => some scalar
  | _ => none

private theorem filter_unique
    {α : Type*} [DecidableEq α] (xs : List α) (f : α → Bool)
    (nodup : xs.Nodup) (candidate : α)
    (member : candidate ∈ xs) (hit : f candidate = true)
    (unique : ∀ other, f other = true → other = candidate) :
    xs.filter f = [candidate] := by
  induction xs with
  | nil => simp at member
  | cons x rest ih =>
      have disjoint := (List.nodup_cons.mp nodup).1
      have restNodup := (List.nodup_cons.mp nodup).2
      by_cases selected : f x = true
      · have xEq := unique x selected
        subst x
        have empty : rest.filter f = [] := by
          cases kept : rest.filter f with
          | nil => rfl
          | cons y tail =>
              have yMem : y ∈ rest.filter f := by rw [kept]; simp
              have yInRest := (List.mem_filter.mp yMem).1
              have yHit := (List.mem_filter.mp yMem).2
              have yEq := unique y yHit
              exact (disjoint (yEq ▸ yInRest)).elim
        simp [selected, empty]
      · have memberRest : candidate ∈ rest := by
          rcases List.mem_cons.mp member with equal | inRest
          · subst x
            exact (selected hit).elim
          · exact inRest
        simp [selected, ih restNodup memberRest]

theorem sourceMatches_singleton
    (d : Nat) (compare : Fin d × Bool → Bool)
    (candidate : Fin d × Bool)
    (hit : compare candidate = true)
    (unique : ∀ other, compare other = true → other = candidate) :
    sourceMatches d compare = [signedScalar d candidate] := by
  simp [sourceMatches,
    filter_unique (candidateOrder d) compare
      (candidateOrder_nodup d) candidate
      (candidateOrder_mem candidate) hit unique]

theorem sourceResult_correct
    (d : Nat) (compare : Fin d × Bool → Bool)
    (candidate : Fin d × Bool)
    (hit : compare candidate = true)
    (unique : ∀ other, compare other = true → other = candidate) :
    sourceResult d compare = some (signedScalar d candidate) := by
  simp [sourceResult, sourceMatches_singleton d compare candidate hit unique]

theorem sourceResult_trace_of_scan
    (d p : Nat) [Fact (Nat.Prime (2 * d + 1))]
    (compare : Fin d × Bool → Bool)
    (trace : ZMod (2 * d + 1))
    (scan : ∃ candidate : Fin d × Bool,
      compare candidate = true ∧
        (∀ other, compare other = true → other = candidate) ∧
        trace =
          (signedScalar d candidate : ZMod (2 * d + 1)) +
            (p : ZMod (2 * d + 1)) /
              (signedScalar d candidate : ZMod (2 * d + 1))) :
    ∃ scalar : Nat,
      sourceResult d compare = some scalar ∧
        trace = (scalar : ZMod (2 * d + 1)) +
          (p : ZMod (2 * d + 1)) / (scalar : ZMod (2 * d + 1)) := by
  rcases scan with ⟨candidate, hit, unique, traceEq⟩
  exact ⟨signedScalar d candidate,
    sourceResult_correct d compare candidate hit unique, traceEq⟩

end Cryptopals.SEAElkiesSignedScanLoop
