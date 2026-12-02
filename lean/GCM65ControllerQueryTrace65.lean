import GCM65OracleCacheWork65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The finite controller's queried tweak sequence. Every query logged here
is the argument passed to its Boolean observation; the consecutive XORs are
the victim cache's delta inputs. This is a mathematical controller trace,
with host-loop correspondence still a separate obligation. -/
namespace Cryptopals.GCM65ControllerQueryTrace65

open Cryptopals.FiniteFirstAccepted
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64TerminalReadout
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM65OracleCacheWork65

def searchIndices (test : Nat → Bool) (start : Nat) : Nat → List Nat
  | 0 => []
  | fuel + 1 =>
      if test start then [start]
      else start :: searchIndices test (start + 1) fuel

theorem search_indices_length (test : Nat → Bool) (start fuel : Nat) :
    (searchIndices test start fuel).length =
      (FiniteFirstAccepted.search test start fuel).queries := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
      cases answer : test start with
      | false => simp [searchIndices, FiniteFirstAccepted.search,
          answer, ih (start + 1)]
      | true => simp [searchIndices, FiniteFirstAccepted.search, answer]

def scanQueries {rows : List Nat} (window : Window rows)
    (observe : Nat → Bool) : List Nat :=
  let test := fun index => observe (emitted window index) && improves window index
  (searchIndices test 1 (2 ^ window.proposal.entries.length - 1)).map
    (emitted window)

theorem scan_queries_length {rows : List Nat} (window : Window rows)
    (observe : Nat → Bool) :
    (scanQueries window observe).length = (scan window observe).queries := by
  unfold scanQueries scan
  simp only [List.length_map]
  exact search_indices_length _ _ _

def terminalQueries (rows : List Nat) : List Nat :=
  if empty : count rows = 0 then []
  else if one : count rows = 1 then
    [probeTweak (vectors rows ⟨0, by omega⟩)]
  else []

theorem terminal_queries_length (rows : List Nat) (observe : Nat → Bool) :
    (terminalQueries rows).length = (terminal rows observe).queries := by
  by_cases empty : count rows = 0
  · simp [terminalQueries, terminal, empty]
  · by_cases one : count rows = 1
    · simp [terminalQueries, terminal, one]
    · simp [terminalQueries, terminal, empty, one]

def runQueries (observe : Nat → Bool) : Nat → List Nat → List Nat
  | 0, rows => terminalQueries rows
  | fuel + 1, rows =>
      if active : 2 ≤ count rows then
        let window := select rows active (preference rows active)
        let searched := scan window observe
        match searched.answer with
        | none => scanQueries window observe
        | some index =>
            let next := canonical
              (appendSuffix rows window.proposal.level (emitted window index))
            scanQueries window observe ++ runQueries observe fuel next
      else terminalQueries rows

theorem run_queries_length (observe : Nat → Bool) (fuel : Nat)
    (rows : List Nat) :
    (runQueries observe fuel rows).length = (run observe fuel rows).queries := by
  induction fuel generalizing rows with
  | zero =>
      simpa [runQueries, run] using terminal_queries_length rows observe
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · simp only [runQueries, run, active, dite_true]
        set window := select rows active (preference rows active)
        cases answer : (scan window observe).answer with
        | none => simpa using scan_queries_length window observe
        | some index =>
            simp only [List.length_append]
            rw [scan_queries_length, ih]
      · simpa [runQueries, run, active] using
          terminal_queries_length rows observe

def recoveryQueries (observe : Nat → Bool) : List Nat :=
  runQueries observe 127 (canonical [])

theorem recovery_queries_length (observe : Nat → Bool) :
    (recoveryQueries observe).length = (recover observe).queries := by
  exact run_queries_length observe 127 (canonical [])

def deltasFrom (previous : BitVec 2176) : List Nat → List (BitVec 2176)
  | [] => []
  | next :: rest =>
      let word := BitVec.ofNat 2176 next
      (word ^^^ previous) :: deltasFrom word rest

theorem deltas_from_length (previous : BitVec 2176) (queries : List Nat) :
    (deltasFrom previous queries).length = queries.length := by
  induction queries generalizing previous with
  | nil => rfl
  | cons next rest ih =>
      simp [deltasFrom, ih]

def recoveryDeltas (observe : Nat → Bool) : List (BitVec 2176) :=
  deltasFrom 0 (recoveryQueries observe)

theorem recovery_deltas_length (observe : Nat → Bool) :
    (recoveryDeltas observe).length = (recover observe).queries := by
  rw [recoveryDeltas, deltas_from_length, recovery_queries_length]

theorem python_computed_oracle_bit_cap (observe : Nat → Bool) :
    initialEffectBitUnits + pythonOracleBitUnits (recoveryDeltas observe) ≤
      338605362869504 :=
  python_oracle_from_recovery observe _ (recovery_deltas_length observe)

theorem csharp_computed_oracle_bit_cap (observe : Nat → Bool) :
    initialEffectBitUnits + csharpOracleBitUnits (recoveryDeltas observe) ≤
      102149875692800 :=
  csharp_oracle_from_recovery observe _ (recovery_deltas_length observe)

end Cryptopals.GCM65ControllerQueryTrace65
