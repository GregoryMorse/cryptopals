import LimbWordArithmetic

set_option autoImplicit false

/-! Exact list/array-index recurrence for little-endian word arithmetic.
The cursor moves left to right, records each outgoing flag, and supplies
that same flag to the next word. Length and flag bounds include empty
inputs. Each source step refines the same total arithmetic chain. -/
namespace Cryptopals.LimbArrayLoops

open Cryptopals.P256CarryLimb
open Cryptopals.LimbWordArithmetic

structure Trace where
  words : List Nat
  flags : List Nat
  final : Nat
  deriving DecidableEq

def scan (step : Nat → Nat → Nat → Nat × Nat) : List (Nat × Nat) → Nat → Trace
  | [], incoming => ⟨[], [], incoming⟩
  | (left, right) :: remaining, incoming =>
      let current := step left right incoming
      let later := scan step remaining current.2
      ⟨current.1 :: later.words, current.2 :: later.flags, later.final⟩

def boundedPairs (pairs : List (Nat × Nat)) : Prop :=
  ∀ pair ∈ pairs, pair.1 < radix ∧ pair.2 < radix

theorem scan_lengths (step : Nat → Nat → Nat → Nat × Nat) (pairs : List (Nat × Nat)) (incoming : Nat) :
    (scan step pairs incoming).words.length = pairs.length ∧
      (scan step pairs incoming).flags.length = pairs.length := by
  induction pairs generalizing incoming with
  | nil => exact ⟨rfl, rfl⟩
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      obtain ⟨words, flags⟩ := ih (step left right incoming).2
      exact ⟨congrArg Nat.succ words, congrArg Nat.succ flags⟩

theorem scan_bounds (step : Nat → Nat → Nat → Nat × Nat)
    (contract : ∀ left right incoming, left < radix → right < radix → incoming ≤ 1 →
      (step left right incoming).1 < radix ∧ (step left right incoming).2 ≤ 1)
    (pairs : List (Nat × Nat)) (incoming : Nat) (bounded : boundedPairs pairs) (bit : incoming ≤ 1) :
    (∀ word ∈ (scan step pairs incoming).words, word < radix) ∧
      (∀ flag ∈ (scan step pairs incoming).flags, flag ≤ 1) ∧ (scan step pairs incoming).final ≤ 1 := by
  induction pairs generalizing incoming with
  | nil => exact ⟨by simp [scan], by simp [scan], bit⟩
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      have current := contract left right incoming (bounded (left, right) (by simp)).1 (bounded (left, right) (by simp)).2 bit
      have later := ih (step left right incoming).2 (by intro pair member; exact bounded pair (by simp [member])) current.2
      dsimp only [scan]
      exact ⟨by simpa only [List.forall_mem_cons] using And.intro current.1 later.1,
        by simpa only [List.forall_mem_cons] using And.intro current.2 later.2.1, later.2.2⟩

theorem scan_refines (source target : Nat → Nat → Nat → Nat × Nat)
    (same : ∀ left right incoming, left < radix → right < radix → incoming ≤ 1 →
      source left right incoming = target left right incoming)
    (contract : ∀ left right incoming, left < radix → right < radix → incoming ≤ 1 →
      (target left right incoming).2 ≤ 1)
    (pairs : List (Nat × Nat)) (incoming : Nat) (bounded : boundedPairs pairs) (bit : incoming ≤ 1) :
    scan source pairs incoming = scan target pairs incoming := by
  induction pairs generalizing incoming with
  | nil => rfl
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      have current := same left right incoming (bounded (left, right) (by simp)).1 (bounded (left, right) (by simp)).2 bit
      have nextBit := contract left right incoming (bounded (left, right) (by simp)).1 (bounded (left, right) (by simp)).2 bit
      simp only [scan, current]
      rw [ih _ (by intro pair member; exact bounded pair (by simp [member])) nextBit]

theorem python_sub_scan (pairs : List (Nat × Nat)) (incoming : Nat)
    (bounded : boundedPairs pairs) (bit : incoming ≤ 1) : scan pythonSub pairs incoming = scan subStep pairs incoming :=
  scan_refines pythonSub subStep python_sub_eq
    (fun left right incoming hl hr hb => (subStep_identity left right incoming hl hr hb).2.2) pairs incoming bounded bit

theorem csharp_sub_scan (pairs : List (Nat × Nat)) (incoming : Nat)
    (bounded : boundedPairs pairs) (bit : incoming ≤ 1) : scan csharpSub pairs incoming = scan subStep pairs incoming :=
  scan_refines csharpSub subStep csharp_sub_eq
    (fun left right incoming hl hr hb => (subStep_identity left right incoming hl hr hb).2.2) pairs incoming bounded bit

theorem widened_add_scan (pairs : List (Nat × Nat)) (incoming : Nat)
    (bounded : boundedPairs pairs) (bit : incoming ≤ 1) : scan widenedAdd pairs incoming = scan addStep pairs incoming :=
  scan_refines widenedAdd addStep widened_add_eq
    (fun left right incoming hl hr hb => (addStep_identity left right incoming hl hr hb).2.2) pairs incoming bounded bit

def packList : List Nat → Nat
  | [] => 0
  | word :: remaining => word + radix * packList remaining

theorem sub_scan_equation (pairs : List (Nat × Nat)) (incoming : Nat)
    (bounded : boundedPairs pairs) (bit : incoming ≤ 1) :
    packList (scan subStep pairs incoming).words + packList (pairs.map Prod.snd) + incoming =
      packList (pairs.map Prod.fst) + radix ^ pairs.length * (scan subStep pairs incoming).final := by
  induction pairs generalizing incoming with
  | nil => simp [scan, packList]
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      have current := subStep_identity left right incoming (bounded (left, right) (by simp)).1 (bounded (left, right) (by simp)).2 bit
      have later := ih (subStep left right incoming).2
        (by intro pair member; exact bounded pair (by simp [member])) current.2.2
      simp only [scan, packList, List.map_cons, List.length_cons, pow_succ]
      linear_combination current.1 + radix * later

theorem add_scan_equation (pairs : List (Nat × Nat)) (incoming : Nat)
    (bounded : boundedPairs pairs) (bit : incoming ≤ 1) :
    packList (scan addStep pairs incoming).words + radix ^ pairs.length * (scan addStep pairs incoming).final =
      packList (pairs.map Prod.fst) + packList (pairs.map Prod.snd) + incoming := by
  induction pairs generalizing incoming with
  | nil => simp [scan, packList]
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      have current := addStep_identity left right incoming (bounded (left, right) (by simp)).1 (bounded (left, right) (by simp)).2 bit
      have later := ih (addStep left right incoming).2
        (by intro pair member; exact bounded pair (by simp [member])) current.2.2
      simp only [scan, packList, List.map_cons, List.length_cons, pow_succ]
      linear_combination current.1 + radix * later

theorem scan_append (step : Nat → Nat → Nat → Nat × Nat)
    (first second : List (Nat × Nat)) (incoming : Nat) :
    scan step (first ++ second) incoming =
      let firstTrace := scan step first incoming
      let suffix := scan step second firstTrace.final
      ⟨firstTrace.words ++ suffix.words, firstTrace.flags ++ suffix.flags, suffix.final⟩ := by
  induction first generalizing incoming with
  | nil => rfl
  | cons pair remaining ih =>
      rcases pair with ⟨left, right⟩
      simp only [List.cons_append, scan, ih, List.cons_append]

end Cryptopals.LimbArrayLoops
