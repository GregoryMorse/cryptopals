import Rsa39SamplerMap
import Timing32WideBytes
import Mathlib.Logic.Equiv.Fin.Basic
import Mathlib.Data.Fintype.BigOperators

/-!
Challenge 39's manual integer sampler. The host folds big-endian bytes by
`value := 256 * value + byte`, then reduces modulo the power-of-two range.
The external entropy premise is that each 129-byte block is an independent
uniform element of the 2^1032-word space.
-/

namespace Cryptopals.Rsa39ByteSampler

open Cryptopals.Rsa39SamplerMap
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.NoisyTimingBudget
open Cryptopals.FixedXor

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def manualDecode (bytes : List Byte) : Nat :=
  bytes.foldl (fun value byte => 256 * value + byte.toNat) 0

theorem manualDecode_eq_wideByteWord (bytes : List Byte) :
    manualDecode bytes = wideByteWord bytes := rfl

theorem manualDecode_129_lt (bytes : List Byte) (h : bytes.length = 129) :
    manualDecode bytes < 2^1032 := by
  rw [manualDecode_eq_wideByteWord]
  have bound := wide_byte_word_lt bytes
  rw [h] at bound
  have radix : (256 : Nat)^129 = 2^1032 := by norm_num [show 256 = 2^8 by decide, ← pow_mul]
  simpa only [radix] using bound

/-- Among H*(2M) equally likely raw words, arithmetic masking modulo 2M
and accepting values below M admits exactly H*M words. This includes all
high bytes discarded by the source mask. -/
theorem raw_acceptance_count (H M : Nat) (hM : 0 < M) :
    ((Finset.univ : Finset (Fin (H * (2 * M)))).filter
      (fun raw => raw.val % (2 * M) < M)).card = H * M := by
  let equiv : Fin H × Fin (2 * M) ≃ Fin (H * (2 * M)) := finProdFinEquiv
  let low : Finset (Fin (2 * M)) := Finset.univ.filter (fun word => word.val < M)
  have hEvent :
      (Finset.univ : Finset (Fin (H * (2 * M)))).filter
        (fun raw => raw.val % (2 * M) < M) =
          (Finset.univ.product low).image equiv := by
    ext raw
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    have hRemainder : (equiv.symm raw).2.val = raw.val % (2 * M) := rfl
    constructor
    · intro h
      apply Finset.mem_image.mpr
      refine ⟨equiv.symm raw, ?_, equiv.apply_symm_apply raw⟩
      apply Finset.mem_product.mpr
      exact ⟨Finset.mem_univ _, Finset.mem_filter.mpr ⟨Finset.mem_univ _,
        by simpa only [hRemainder] using h⟩⟩
    · intro h
      obtain ⟨pair, hPair, rfl⟩ := Finset.mem_image.mp h
      have hLow := (Finset.mem_filter.mp (Finset.mem_product.mp hPair).2).2
      change (pair.2.val + (2 * M) * pair.1.val) % (2 * M) < M
      rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt pair.2.isLt]
      exact hLow
  rw [hEvent, Finset.card_image_iff.mpr]
  · simp [low, Finset.card_product, masked_half_acceptance_count M hM]
  · exact equiv.injective.injOn

/-- Every masked residue has exactly H raw preimages, including residues
that the rejection test will discard. -/
theorem raw_residue_fiber_count (H M : Nat) (target : Fin (2 * M)) :
    ((Finset.univ : Finset (Fin (H * (2 * M)))).filter
      (fun raw => raw.val % (2 * M) = target.val)).card = H := by
  let equiv : Fin H × Fin (2 * M) ≃ Fin (H * (2 * M)) := finProdFinEquiv
  have hFiber :
      (Finset.univ : Finset (Fin (H * (2 * M)))).filter
        (fun raw => raw.val % (2 * M) = target.val) =
          (Finset.univ.product {target}).image equiv := by
    ext raw
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    have hRemainder : (equiv.symm raw).2.val = raw.val % (2 * M) := rfl
    constructor
    · intro h
      apply Finset.mem_image.mpr
      refine ⟨equiv.symm raw, ?_, equiv.apply_symm_apply raw⟩
      apply Finset.mem_product.mpr
      exact ⟨Finset.mem_univ _, Finset.mem_singleton.mpr (Fin.ext (hRemainder.trans h))⟩
    · intro h
      obtain ⟨pair, hPair, rfl⟩ := Finset.mem_image.mp h
      have hTarget := Finset.mem_singleton.mp (Finset.mem_product.mp hPair).2
      change (pair.2.val + (2 * M) * pair.1.val) % (2 * M) = target.val
      rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt pair.2.isLt]
      exact congrArg Fin.val hTarget
  rw [hFiber, Finset.card_image_iff.mpr]
  · simp
  · exact equiv.injective.injOn

def maskedWord (H M : Nat) (hM : 0 < M)
    (raw : Fin (H * (2 * M))) : Fin (2 * M) :=
  ⟨raw.val % (2 * M), Nat.mod_lt _ (by omega)⟩

theorem raw_event_card (H M : Nat) (hM : 0 < M)
    (event : Finset (Fin (2 * M))) :
    ((Finset.univ : Finset (Fin (H * (2 * M)))).filter
      (fun raw => maskedWord H M hM raw ∈ event)).card =
      H * event.card := by
  calc
    ((Finset.univ : Finset (Fin (H * (2 * M)))).filter
      (fun raw => maskedWord H M hM raw ∈ event)).card =
        ∑ word ∈ event,
          ((Finset.univ : Finset (Fin (H * (2 * M)))).filter
            (fun raw => maskedWord H M hM raw = word)).card := by
          exact (Finset.sum_card_fiberwise_eq_card_filter
            Finset.univ event (maskedWord H M hM)).symm
    _ = ∑ _word ∈ event, H := by
      apply Finset.sum_congr rfl
      intro word _
      simpa only [maskedWord, Fin.ext_iff] using
        raw_residue_fiber_count H M word
    _ = H * event.card := by simp [Nat.mul_comm]

/-- Split each raw word into its ignored high coordinate and its masked
low coordinate. The equivalence applies pointwise to a complete draw table. -/
def rawTableEquiv (H M attempts : Nat) :
    (Fin attempts → Fin (H * (2 * M))) ≃
      ((Fin attempts → Fin H) × (Fin attempts → Fin (2 * M))) where
  toFun draws :=
    (fun index => (finProdFinEquiv.symm (draws index)).1,
     fun index => (finProdFinEquiv.symm (draws index)).2)
  invFun pair index := finProdFinEquiv (pair.1 index, pair.2 index)
  left_inv draws := by
    funext index
    exact finProdFinEquiv.apply_symm_apply (draws index)
  right_inv pair := by
    apply Prod.ext <;> funext index <;> simp

theorem rawTableEquiv_masked (H M attempts : Nat) (hM : 0 < M)
    (draws : Fin attempts → Fin (H * (2 * M))) (index : Fin attempts) :
    (rawTableEquiv H M attempts draws).2 index =
      maskedWord H M hM (draws index) := rfl

/-- For every event of complete masked-word tables, the raw source table
has precisely `H^attempts` preimages per masked table. This is the exact
finite IID pushforward law needed to transfer first-hit probabilities. -/
theorem rawTable_event_card (H M attempts : Nat)
    (event : Finset (Fin attempts → Fin (2 * M))) :
    ((Finset.univ : Finset (Fin attempts → Fin (H * (2 * M)))).filter
      (fun draws => (rawTableEquiv H M attempts draws).2 ∈ event)).card =
      H^attempts * event.card := by
  let equiv := rawTableEquiv H M attempts
  have hEvent :
      (Finset.univ : Finset (Fin attempts → Fin (H * (2 * M)))).filter
        (fun draws => (equiv draws).2 ∈ event) =
          ((Finset.univ : Finset (Fin attempts → Fin H)).product event).image
            equiv.symm := by
    ext draws
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    constructor
    · intro h
      apply Finset.mem_image.mpr
      exact ⟨equiv draws, Finset.mem_product.mpr ⟨Finset.mem_univ _, h⟩,
        equiv.symm_apply_apply draws⟩
    · intro h
      obtain ⟨pair, hPair, rfl⟩ := Finset.mem_image.mp h
      simpa only [equiv.apply_symm_apply] using (Finset.mem_product.mp hPair).2
  rw [hEvent, Finset.card_image_iff.mpr]
  · simp
  · exact equiv.symm.injective.injOn

/-- The accepted 4K-valued mask residues whose forced middle-bit core
belongs to an arbitrary finite event. -/
def acceptedCoreEvent (K : Nat) (hK : 0 < K)
    (event : Finset (Fin K)) : Finset (Fin (2 * (4 * K))) :=
  ((Finset.univ : Finset (Fin (4 * K))).filter
    (fun word => coreMap K hK word ∈ event)).image
      (fun word => (⟨word.val, by omega⟩ : Fin (2 * (4 * K))))

theorem acceptedCoreEvent_card (K : Nat) (hK : 0 < K)
    (event : Finset (Fin K)) :
    (acceptedCoreEvent K hK event).card = 4 * event.card := by
  unfold acceptedCoreEvent
  rw [Finset.card_image_iff.mpr]
  · exact coreMap_event_card K hK event
  · intro a _ b _ h
    apply Fin.ext
    simpa using congrArg Fin.val h

/-- One source-shaped 129-byte draw is an H*(8K)-word: mask to 8K,
reject the upper half, and force top/low bits on the accepted 4K word.
Every candidate-core event has exactly H*4*|event| raw preimages. -/
theorem raw_core_event_card (H K : Nat) (hK : 0 < K)
    (event : Finset (Fin K)) :
    ((Finset.univ : Finset (Fin (H * (2 * (4 * K))))).filter
      (fun raw => maskedWord H (4 * K) (by omega) raw ∈
        acceptedCoreEvent K hK event)).card =
      H * (4 * event.card) := by
  rw [raw_event_card, acceptedCoreEvent_card]

/-- At the default RSA candidate bound, the 129-byte raw word is 1032 bits.
After the 1025-bit mask and `<2^1024` test, exactly half of those words
accept, and each accepted 1024-bit value has 128 raw preimages. -/
theorem source_raw_acceptance_count :
    ((Finset.univ : Finset (Fin (2^1032))).filter
      (fun raw => raw.val % (2^1025) < 2^1024)).card = 2^1031 := by
  have h := raw_acceptance_count 128 (2^1024) (by positivity)
  have hSpace : 128 * (2 * 2^1024) = 2^1032 := by decide
  have hMask : 2 * 2^1024 = 2^1025 := by decide
  have hResult : 128 * 2^1024 = 2^1031 := by decide
  rw [hSpace, hMask, hResult] at h
  exact h

/-- Exactly 512 of the 2^1032 raw 129-byte words map to each eligible
prime core: 128 ignored high-bit patterns and four forced-bit preimages. -/
theorem source_prime_raw_count :
    ((Finset.univ : Finset (Fin (128 * (2 * (4 * 2^1022))))).filter
      (fun raw => maskedWord 128 (4 * 2^1022) (by positivity) raw ∈
        acceptedCoreEvent (2^1022) (by positivity) primeCores)).card =
      512 * primeCores.card := by
  have h := raw_core_event_card 128 (2^1022) (by positivity) primeCores
  have hCore : 128 * (4 * primeCores.card) = 512 * primeCores.card := by omega
  rw [hCore] at h
  exact h

/-- The unconditional raw-word prime-hit probability is at least 1/1600.
The accepted-word probability is 1/800; the factor of two here explicitly
includes the mask's rejection bit. -/
theorem source_prime_raw_density (h : PrimePopulationLowerBound) :
    1600 * ((Finset.univ : Finset (Fin (128 * (2 * (4 * 2^1022))))).filter
      (fun raw => maskedWord 128 (4 * 2^1022) (by positivity) raw ∈
        acceptedCoreEvent (2^1022) (by positivity) primeCores)).card ≥
      Fintype.card (Fin (128 * (2 * (4 * 2^1022)))) := by
  rw [source_prime_raw_count]
  simp only [Fintype.card_fin]
  unfold PrimePopulationLowerBound at h
  have hScaled := Nat.mul_le_mul_left 1024 h
  have hLeft (n : Nat) : 1024 * (800 * n) = 1600 * (512 * n) := by omega
  rw [hLeft] at hScaled
  have hRight : 1024 * 2^1022 = 128 * (2 * (4 * 2^1022)) := by decide
  rw [hRight] at hScaled
  exact hScaled

end Cryptopals.Rsa39ByteSampler
