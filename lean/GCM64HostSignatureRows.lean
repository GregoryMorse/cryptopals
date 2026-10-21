import GCM64PackedBasisCertificate
import GCM64PackedEdit
import GCM64UniversalWordWindow
import Mathlib.Logic.Equiv.Fin.Basic

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Structure the Challenge 64 host's nested output-bit/candidate loops as
a product index. Flattening that product to the integer loop order is the
remaining literal source refinement. -/
namespace Cryptopals.GCM64HostSignatureRows

open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64PackedEdit
open Cryptopals.GCM64UniversalWordWindow
open Cryptopals.GF128Rabin

def lowOutput (row : Fin 16) : Fin 32 := ⟨row.val, by omega⟩
def highOutput (row : Fin 16) : Fin 32 := ⟨row.val + 16, by omega⟩

def forcedRows {count : Nat} (candidates : Fin count → GF128Bit.Word) :
    Fin (16 * count) → Nat :=
  fun index => candidateEquation
    (lowOutput (finProdFinEquiv.symm index).1)
    (candidates (finProdFinEquiv.symm index).2).toNat

def residualRows {count : Nat} (candidates : Fin count → GF128Bit.Word) :
    Fin (16 * count) → Nat :=
  fun index => candidateEquation
    (highOutput (finProdFinEquiv.symm index).1)
    (candidates (finProdFinEquiv.symm index).2).toNat

theorem forcedRows_nested_index {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (row : Fin 16) (candidate : Fin count) :
    forcedRows candidates (finProdFinEquiv (row, candidate)) =
      candidateEquation (lowOutput row) (candidates candidate).toNat := by
  simp [forcedRows]

theorem residualRows_nested_index {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (row : Fin 16) (candidate : Fin count) :
    residualRows candidates (finProdFinEquiv (row, candidate)) =
      candidateEquation (highOutput row) (candidates candidate).toNat := by
  simp [residualRows]

def residualSlot {count : Nat} (slot : Fin count × Fin 32)
    (high : 16 ≤ slot.2.val) : Fin (16 * count) :=
  finProdFinEquiv (⟨slot.2.val - 16, by omega⟩, slot.1)

theorem residualRows_slot {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (slot : Fin count × Fin 32) (high : 16 ≤ slot.2.val) :
    residualRows candidates (residualSlot slot high) =
      candidateEquation slot.2 (candidates slot.1).toNat := by
  have outputEq :
      highOutput (⟨slot.2.val - 16, by omega⟩ : Fin 16) = slot.2 := by
    apply Fin.ext
    simp only [highOutput]
    omega
  simp only [residualRows, residualSlot, Equiv.symm_apply_apply, outputEq]

theorem selected_slot_high {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (choices : Fin 17 → Fin 17 → GF128Bit.Word)
    (slots : Fin 17 → Fin count × Fin 32)
    (forced : ∀ choice : Fin 17, ∀ candidate : Fin count,
      ∀ output : Fin 32, output.val < 16 →
        wordEffect (choices choice) (candidates candidate) output = 0)
    (identity : ∀ choice other : Fin 17,
      wordEffect (choices choice)
        (candidates (slots other).1) (slots other).2 =
          if choice = other then 1 else 0)
    (index : Fin 17) : 16 ≤ (slots index).2.val := by
  by_contra low
  have zero := forced index (slots index).1 (slots index).2 (by omega)
  have one : wordEffect (choices index)
      (candidates (slots index).1) (slots index).2 = 1 := by
    simpa using identity index index
  rw [zero] at one
  exact zero_ne_one one

theorem packed_universal_forced_zero {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (choices : Fin 17 → Fin 17 → GF128Bit.Word)
    (forced : ∀ choice : Fin 17, ∀ candidate : Fin count,
      ∀ output : Fin 32, output.val < 16 →
        wordEffect (choices choice) (candidates candidate) output = 0)
    (choice : Fin 17) :
    rowMap (unpackRows (forcedRows candidates))
      (unpack (packEdits (choices choice))) = 0 := by
  rw [rowMap_zero_iff]
  intro index
  let row := (finProdFinEquiv.symm index).1
  let candidate := (finProdFinEquiv.symm index).2
  change dot (unpack
      (candidateEquation (lowOutput row) (candidates candidate).toNat))
    (unpack (packEdits (choices choice))) = 0
  rw [← manualPackedDot_eq_linear_dot _ _ (packEdits_lt _)]
  rw [packed_edit_effect]
  exact forced choice candidate (lowOutput row) (by simp [lowOutput])

noncomputable def residualEffect {count : Nat}
    (candidates : Fin count → GF128Bit.Word) :
    (Fin 2176 → ZMod 2) →ₗ[ZMod 2]
      (Fin (16 * count) → ZMod 2) :=
  rowMap (unpackRows (residualRows candidates))

def packedWitness (choices : Fin 17 → Fin 17 → GF128Bit.Word) :
    Fin 17 → Fin 2176 → ZMod 2 :=
  fun choice => unpack (packEdits (choices choice))

theorem packed_universal_residual_independent {count : Nat}
    (candidates : Fin count → GF128Bit.Word)
    (choices : Fin 17 → Fin 17 → GF128Bit.Word)
    (slots : Fin 17 → Fin count × Fin 32)
    (forced : ∀ choice : Fin 17, ∀ candidate : Fin count,
      ∀ output : Fin 32, output.val < 16 →
        wordEffect (choices choice) (candidates candidate) output = 0)
    (identity : ∀ choice other : Fin 17,
      wordEffect (choices choice)
        (candidates (slots other).1) (slots other).2 =
          if choice = other then 1 else 0) :
    LinearIndependent (ZMod 2)
      (residualEffect candidates ∘ packedWitness choices) := by
  rw [linearIndependent_iff']
  intro selected coefficients vanishes choice included
  let slot := slots choice
  have high : 16 ≤ slot.2.val :=
    selected_slot_high candidates choices slots forced identity choice
  let position := residualSlot slot high
  have coordinate (index : Fin 17) :
      residualEffect candidates (packedWitness choices index) position =
          if index = choice then 1 else 0 := by
    unfold residualEffect packedWitness
    change dot (unpack (residualRows candidates position))
      (unpack (packEdits (choices index))) = _
    rw [residualRows_slot candidates slot high]
    rw [← manualPackedDot_eq_linear_dot _ _ (packEdits_lt _)]
    rw [packed_edit_effect]
    exact identity index choice
  have atPosition := congrFun vanishes position
  simp only [Finset.sum_apply, Pi.smul_apply, Pi.zero_apply,
    Function.comp_apply] at atPosition
  have sumEq :
      (∑ index ∈ selected,
        coefficients index •
          residualEffect candidates (packedWitness choices index) position) =
      ∑ index ∈ selected,
        coefficients index * (if index = choice then 1 else 0) := by
    apply Finset.sum_congr rfl
    intro index _
    rw [coordinate]
    simp only [smul_eq_mul]
  rw [sumEq] at atPosition
  simpa [included] using atPosition

end Cryptopals.GCM64HostSignatureRows
