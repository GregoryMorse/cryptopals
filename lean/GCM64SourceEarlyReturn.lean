import GCM64SourceWindow

set_option autoImplicit false

/-! The hosts' explicit-span loop returns as soon as the requested number
    of independent tweak/signature pairs has been selected. -/
namespace Cryptopals.GCM64SourceEarlyReturn

open Cryptopals.GCM64PairedSelector
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64SourceWindow
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GF128Rabin

def earlyWindow (width : Nat) (sums : Finset Nat) :
    List (Nat × Nat) → List (Nat × Nat)
  | [] => []
  | pair :: rest =>
      if width = 0 then []
      else if pair.2 ∈ sums then earlyWindow width sums rest
      else pair :: earlyWindow (width - 1) (packedStep sums pair.2) rest

theorem earlyWindow_eq_take_pairedGreedy (width : Nat)
    (sums : Finset Nat) (pairs : List (Nat × Nat)) :
    earlyWindow width sums pairs = (pairedGreedy sums pairs).take width := by
  induction pairs generalizing width sums with
  | nil => simp [earlyWindow, pairedGreedy]
  | cons pair rest ih =>
      cases width with
      | zero => simp [earlyWindow]
      | succ slots =>
          by_cases member : pair.2 ∈ sums
          · simp [earlyWindow, pairedGreedy, member, ih]
          · simp [earlyWindow, pairedGreedy, member, ih]

theorem earlyWindow_full (width : Nat) (sums : Finset Nat)
    (pairs : List (Nat × Nat))
    (enough : width ≤ (pairedGreedy sums pairs).length) :
    (earlyWindow width sums pairs).length = width := by
  rw [earlyWindow_eq_take_pairedGreedy, List.length_take]
  exact Nat.min_eq_left enough

theorem certified_source_early_window_full
    {candidateCount freeCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => wordToField (candidates index)))
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      Cryptopals.GCMLengthExtension.manualPackedDot 2176
        (forcedRows candidates row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedRows candidates)))) +
        freeCount = 2176) :
    (earlyWindow 17 {0} (sourcePairs candidates vectors)).length = 17 := by
  apply earlyWindow_full
  exact source_pairs_select_seventeen atLeastTwo candidates independent
    vectors freeColumns bounded annihilates identity dimension

theorem certified_source_early_window_eq_returned
    {candidateCount freeCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (vectors : Fin freeCount → Nat) :
    (earlyWindow 17 {0} (sourcePairs candidates vectors)).map Prod.fst =
      returnedWindow candidates vectors := by
  simp [earlyWindow_eq_take_pairedGreedy, returnedWindow]

end Cryptopals.GCM64SourceEarlyReturn
