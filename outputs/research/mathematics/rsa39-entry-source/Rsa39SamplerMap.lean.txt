import Rsa39PrimeBudget
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

/-!
The source's `word | topBit | 1` map, expressed as arithmetic on the
1024-bit accepted sampler word. The core comprises bits 1 through 1022.
-/

namespace Cryptopals.Rsa39SamplerMap

open Cryptopals.Rsa39PrimeBudget

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

/-- If `0 ≤ word < 4*M`, the middle-bit core is `(word/2) % M`.
Its four preimages have the two choices of high bit and low bit. -/
theorem core_four_preimages (M core word : Nat)
    (_hM : 0 < M) (hCore : core < M) (hWord : word < 4 * M) :
    (word / 2) % M = core ↔
      word = 2 * core ∨ word = 2 * core + 1 ∨
      word = 2 * M + 2 * core ∨
      word = 2 * M + 2 * core + 1 := by
  have hHalf : word / 2 < 2 * M := by
    omega
  have hWordDecomp : word = 2 * (word / 2) + word % 2 := by
    have h := Nat.mod_add_div word 2
    omega
  have hParity : word % 2 < 2 := Nat.mod_lt _ (by decide)
  constructor
  · intro hCoreEq
    by_cases hLow : word / 2 < M
    · rw [Nat.mod_eq_of_lt hLow] at hCoreEq
      omega
    · have hHigh : M ≤ word / 2 := Nat.le_of_not_gt hLow
      rw [Nat.mod_eq_sub_mod hHigh, Nat.mod_eq_of_lt (show word / 2 - M < M by omega)] at hCoreEq
      omega
  · intro h
    rcases h with rfl | rfl | rfl | rfl
    · have hDiv : 2 * core / 2 = core := by omega
      rw [hDiv]
      exact Nat.mod_eq_of_lt hCore
    · have hDiv : (2 * core + 1) / 2 = core := by omega
      rw [hDiv]
      exact Nat.mod_eq_of_lt hCore
    · have hDiv : (2 * M + 2 * core) / 2 = M + core := by omega
      rw [hDiv, Nat.mod_eq_sub_mod (by omega : M + core ≥ M)]
      simpa using Nat.mod_eq_of_lt hCore
    · have hDiv : (2 * M + 2 * core + 1) / 2 = M + core := by omega
      rw [hDiv, Nat.mod_eq_sub_mod (by omega : M + core ≥ M)]
      simpa using Nat.mod_eq_of_lt hCore

/-- The source's top/odd forcing discards exactly two independent word bits:
each middle-bit core has four distinct raw accepted-word preimages. -/
theorem core_fiber_card (M core : Nat) (hM : 0 < M) (hCore : core < M) :
    ((Finset.univ : Finset (Fin (4 * M))).filter
      (fun word => (word.val / 2) % M = core)).card = 4 := by
  let a : Fin (4 * M) := ⟨2 * core, by omega⟩
  let b : Fin (4 * M) := ⟨2 * core + 1, by omega⟩
  let c : Fin (4 * M) := ⟨2 * M + 2 * core, by omega⟩
  let d : Fin (4 * M) := ⟨2 * M + 2 * core + 1, by omega⟩
  have hFiber :
      (Finset.univ : Finset (Fin (4 * M))).filter
        (fun word => (word.val / 2) % M = core) = {a, b, c, d} := by
    ext word
    simp only [Finset.mem_filter, Finset.mem_univ, true_and,
      Finset.mem_insert, Finset.mem_singleton]
    simpa only [Fin.ext_iff, a, b, c, d] using
      core_four_preimages M core word.val hM hCore word.isLt
  rw [hFiber]
  have hab : a ≠ b := by intro h; have := congrArg Fin.val h; dsimp [a, b] at this; omega
  have hac : a ≠ c := by intro h; have := congrArg Fin.val h; dsimp [a, c] at this; omega
  have had : a ≠ d := by intro h; have := congrArg Fin.val h; dsimp [a, d] at this; omega
  have hbc : b ≠ c := by intro h; have := congrArg Fin.val h; dsimp [b, c] at this; omega
  have hbd : b ≠ d := by intro h; have := congrArg Fin.val h; dsimp [b, d] at this; omega
  have hcd : c ≠ d := by intro h; have := congrArg Fin.val h; dsimp [c, d] at this; omega
  simp [hab, hac, had, hbc, hbd, hcd]

def coreMap (M : Nat) (hM : 0 < M) (word : Fin (4 * M)) : Fin M :=
  ⟨(word.val / 2) % M, Nat.mod_lt _ hM⟩

theorem coreMap_fiber_card (M : Nat) (hM : 0 < M) (core : Fin M) :
    ((Finset.univ : Finset (Fin (4 * M))).filter
      (fun word => coreMap M hM word = core)).card = 4 := by
  simpa only [coreMap, Fin.ext_iff] using
    core_fiber_card M core.val hM core.isLt

/-- A uniform accepted word induces the exact uniform distribution on
candidate cores, for every finite event of cores, without enumerating the
2^1024-element word space. -/
theorem coreMap_event_card (M : Nat) (hM : 0 < M)
    (event : Finset (Fin M)) :
    ((Finset.univ : Finset (Fin (4 * M))).filter
      (fun word => coreMap M hM word ∈ event)).card =
      4 * event.card := by
  calc
    ((Finset.univ : Finset (Fin (4 * M))).filter
      (fun word => coreMap M hM word ∈ event)).card =
        ∑ core ∈ event,
          ((Finset.univ : Finset (Fin (4 * M))).filter
            (fun word => coreMap M hM word = core)).card := by
          exact (Finset.sum_card_fiberwise_eq_card_filter
            Finset.univ event (coreMap M hM)).symm
    _ = ∑ _core ∈ event, 4 := by
      apply Finset.sum_congr rfl
      intro core _
      exact coreMap_fiber_card M hM core
    _ = 4 * event.card := by simp [Nat.mul_comm]

/-- The published prime-population premise transfers exactly from cores to
the accepted 1024-bit source words. Thus each independent accepted word hits
an eligible prime with probability at least 1/800. -/
theorem source_prime_word_density (h : PrimePopulationLowerBound) :
    800 * ((Finset.univ : Finset (Fin (4 * 2^1022))).filter
      (fun word => coreMap (2^1022) (by positivity) word ∈ primeCores)).card ≥
      Fintype.card (Fin (4 * 2^1022)) := by
  rw [coreMap_event_card]
  simp only [Fintype.card_fin]
  unfold PrimePopulationLowerBound at h
  have hFour := Nat.mul_le_mul_left 4 h
  have hReorder (n : Nat) : 4 * (800 * n) = 800 * (4 * n) := by ac_rfl
  rw [hReorder] at hFour
  exact hFour

/-- The source's `random_below(2^1024)` keeps a 1025-bit masked value and
accepts iff it is below `2^1024`: precisely half of those masked values
accept. This theorem is parametric in the bound to keep kernel reduction small. -/
theorem masked_half_acceptance_count (M : Nat) (hM : 0 < M) :
    ((Finset.univ : Finset (Fin (2 * M))).filter
      (fun word => word.val < M)).card = M := by
  let embed : Fin M → Fin (2 * M) := fun core => ⟨core.val, by omega⟩
  have hInjective : Function.Injective embed := by
    intro a b h
    apply Fin.ext
    simpa [embed] using congrArg Fin.val h
  have hFilter :
      (Finset.univ : Finset (Fin (2 * M))).filter
        (fun word => word.val < M) = Finset.univ.image embed := by
    ext word
    simp only [Finset.mem_filter, Finset.mem_univ, true_and,
      Finset.mem_image]
    constructor
    · intro h
      exact ⟨⟨word.val, h⟩, by simp [embed]⟩
    · rintro ⟨core, _, rfl⟩
      exact core.isLt
  rw [hFilter, Finset.card_image_iff.mpr]
  · simp
  · exact hInjective.injOn

/-- At the RSA default, the middle-bit core has the advertised 1022-bit
range and the forced candidate lies in the 1024-bit interval. The host's
bitwise `word | topBit | 1` to arithmetic-candidate identity is a separate
source-refinement obligation. -/
theorem source_forced_candidate (word : Nat) (_hWord : word < 2^1024) :
    let core := (word / 2) % (2^1022)
    core < 2^1022 ∧
      2^1023 + 2 * core + 1 < 2^1024 := by
  dsimp
  constructor
  · exact Nat.mod_lt _ (by positivity)
  · have hCore := Nat.mod_lt (word / 2) (show 0 < 2^1022 by positivity)
    omega

end Cryptopals.Rsa39SamplerMap
