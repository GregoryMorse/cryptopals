import GCM64PackedCertifiedSelector
import GCM64PairedSelector

set_option autoImplicit false

/-! The source fallback scans basis tweaks together with their independently
recomputed row signatures, and returns the first seventeen selected tweaks. -/
namespace Cryptopals.GCM64SourceWindow

open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedSignatureEffect
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GF128Rabin
open Cryptopals.GCM64PairedSelector

def sourcePairs {candidateCount freeCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (vectors : Fin freeCount → Nat) : List (Nat × Nat) :=
  List.ofFn (fun index : Fin freeCount =>
    (vectors index, sourceRowSignature candidates (vectors index)))

def returnedWindow {candidateCount freeCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (vectors : Fin freeCount → Nat) : List Nat :=
  ((pairedGreedy {0} (sourcePairs candidates vectors)).take 17).map Prod.fst

theorem returned_window_signatures_nodup {candidateCount freeCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (vectors : Fin freeCount → Nat) :
    (((pairedGreedy {0} (sourcePairs candidates vectors)).take 17).map
      Prod.snd).Nodup := by
  have all := pairedGreedy_signatures_nodup {0}
    (sourcePairs candidates vectors) (by simp)
  change List.Pairwise (fun left right => left ≠ right)
    (((pairedGreedy {0} (sourcePairs candidates vectors)).take 17).map
      Prod.snd)
  simpa only [List.map_take] using (List.Pairwise.take (i := 17) all)

theorem returned_window_signatures_independent
    {candidateCount freeCount : Nat}
    (candidates : Fin candidateCount → GF128Bit.Word)
    (vectors : Fin freeCount → Nat) :
    LinearIndepOn (ZMod 2) id
      (((((pairedGreedy {0} (sourcePairs candidates vectors)).take 17).map
        Prod.snd).toFinset).image
          (Cryptopals.GCM64PackedSignatureSpan.unpackBits
            (16 * candidateCount)) :
        Set (Fin (16 * candidateCount) → ZMod 2)) := by
  apply pairedGreedy_prefix_independent
  intro pair member
  rw [sourcePairs] at member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  rw [sourceRowSignature_eq_packedSignature]
  exact packedSignature_bounded candidates (vectors index)

theorem source_pairs_select_seventeen {candidateCount freeCount : Nat}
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
    17 ≤ (pairedGreedy {0} (sourcePairs candidates vectors)).length := by
  apply pairedGreedy_at_least_seventeen
  have signatures :
      (sourcePairs candidates vectors).map Prod.snd =
        List.ofFn (fun index : Fin freeCount =>
          sourceRowSignature candidates (vectors index)) := by
    simp only [sourcePairs, List.map_ofFn, Function.comp_def]
  rw [signatures]
  exact Cryptopals.GCM64PackedCertifiedSelector.source_row_fallback_finds_seventeen
    atLeastTwo candidates independent vectors freeColumns bounded
    annihilates identity dimension

theorem returned_window_has_seventeen {candidateCount freeCount : Nat}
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
    (returnedWindow candidates vectors).length = 17 := by
  have enough := source_pairs_select_seventeen atLeastTwo candidates independent
    vectors freeColumns bounded annihilates identity dimension
  simp only [returnedWindow, List.length_map, List.length_take]
  exact Nat.min_eq_left enough

end Cryptopals.GCM64SourceWindow
