import SEAEntrySamplerWork
import Mathlib.Data.Fin.Tuple.Basic
import Mathlib.Logic.Equiv.Fin.Basic
import Mathlib.Data.Fintype.BigOperators

set_option autoImplicit false
set_option Elab.async false

/-! A fixed-width byte word is equivalent to a high coordinate and the
residue used by the original sampler. The table law counts every choice of
the discarded bits, including when the sampler's bound is itself a power of two. -/
namespace Cryptopals.SEAEntryByteLaw

open SEAEntryByteWork (Byte)
open SEAEntrySamplerWork (width range)

private def emptyWord : (Fin 0 → Byte) ≃ Fin 1 where
  toFun _ := 0
  invFun _ index := index.elim0
  left_inv _ := funext fun index => index.elim0
  right_inv index := Fin.ext (by have bound := index.isLt; change 0 = index.val; omega)

def byteWord : (count : Nat) → (Fin count → Byte) ≃ Fin (256 ^ count)
  | 0 => emptyWord
  | count + 1 =>
      (Fin.consEquiv (fun _ : Fin (count + 1) => Byte)).symm.trans <|
        ((Equiv.refl Byte).prodCongr (byteWord count)).trans <|
          finProdFinEquiv.trans (finCongr (by rw [pow_succ, Nat.mul_comm]))

private theorem decode_start (bytes : List Byte) (initial : Nat) :
    (SEAEntryByteWork.loop bytes initial).value =
      256 ^ bytes.length * initial + (SEAEntryByteWork.compute bytes).value := by
  induction bytes generalizing initial with
  | nil => simp [SEAEntryByteWork.loop, SEAEntryByteWork.compute]
  | cons head tail ih =>
      simp only [SEAEntryByteWork.compute, SEAEntryByteWork.loop, SEAEntryByteWork.next, List.length_cons,
        Nat.mul_zero, Nat.zero_add]
      rw [ih (256 * initial + head.val), ih head.val]
      simp only [pow_succ, Nat.mul_add, Nat.mul_assoc, Nat.add_assoc]

theorem byte_word_value (count : Nat) (bytes : Fin count → Byte) :
    (byteWord count bytes).val = (SEAEntryByteWork.compute (List.ofFn bytes)).value := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [List.ofFn_succ, byteWord]
      simp only [SEAEntryByteWork.compute, SEAEntryByteWork.loop, SEAEntryByteWork.next, Nat.mul_zero, Nat.zero_add]
      change (byteWord count (fun index => bytes index.succ)).val + 256 ^ count * (bytes 0).val =
        (SEAEntryByteWork.loop (List.ofFn (fun index : Fin count => bytes index.succ)) (bytes 0).val).value
      rw [ih, decode_start, List.length_ofFn, Nat.add_comm]

def highRange (bound : Nat) : Nat := 2 ^ (8 * width bound - bound.size)

theorem radix_factor (bound : Nat) : 256 ^ width bound = highRange bound * range bound := by
  have fits : bound.size ≤ 8 * width bound := by unfold width; omega
  rw [show (256 : Nat) = 2 ^ 8 by decide, ← pow_mul, highRange, range, ← pow_add,
    Nat.sub_add_cancel fits]

def splitWord (bound : Nat) :
    (Fin (width bound) → Byte) ≃ Fin (highRange bound) × Fin (range bound) :=
  (byteWord (width bound)).trans ((finCongr (radix_factor bound)).trans finProdFinEquiv.symm)

theorem split_word_low (bound : Nat) (bytes : Fin (width bound) → Byte) :
    (splitWord bound bytes).2.val = (SEAEntryByteWork.compute (List.ofFn bytes)).value % range bound := by
  change (byteWord (width bound) bytes).val % range bound = _
  rw [byte_word_value]

abbrev RawTable (bound rounds cap : Nat) := Fin rounds → Fin cap → Fin (width bound) → Byte
abbrev HighTable (bound rounds cap : Nat) := Fin rounds → Fin cap → Fin (highRange bound)
abbrev LowTable (bound rounds cap : Nat) := Fin rounds → Fin cap → Fin (range bound)

def splitTable (bound rounds cap : Nat) :
    RawTable bound rounds cap ≃ HighTable bound rounds cap × LowTable bound rounds cap where
  toFun table :=
    (fun row column => (splitWord bound (table row column)).1,
     fun row column => (splitWord bound (table row column)).2)
  invFun pair row column := (splitWord bound).symm (pair.1 row column, pair.2 row column)
  left_inv table := by
    funext row column
    exact (splitWord bound).symm_apply_apply (table row column)
  right_inv pair := by
    apply Prod.ext <;> funext row column <;> simp

def sourceTable {bound rounds cap : Nat} (table : RawTable bound rounds cap) :
    Nat → SEAEntrySamplerWork.Words :=
  fun row column =>
    if i : row < rounds then
      if j : column < cap then List.ofFn (table ⟨row, i⟩ ⟨column, j⟩)
      else List.replicate (width bound) 0
    else List.replicate (width bound) 0

theorem source_table_width {bound rounds cap : Nat} (table : RawTable bound rounds cap) :
    ∀ i j, (sourceTable table i j).length = width bound := by
  intro i j
  unfold sourceTable
  split
  · split <;> simp
  · simp

theorem source_table_mask {bound rounds cap : Nat} (table : RawTable bound rounds cap)
    (i : Fin rounds) (j : Fin cap) :
    (SEAEntryByteWork.compute (sourceTable table i.val j.val)).value % range bound =
      ((splitTable bound rounds cap table).2 i j).val := by
  simpa only [sourceTable, i.isLt, j.isLt, ↓reduceDIte, splitTable, Equiv.coe_fn_mk] using
    (split_word_low bound (table i j)).symm

noncomputable def rawEvent {bound rounds cap : Nat} (event : Finset (LowTable bound rounds cap)) :
    Finset (RawTable bound rounds cap) := by
  classical
  exact Finset.univ.filter (fun table => (splitTable bound rounds cap table).2 ∈ event)

theorem mem_raw_event {bound rounds cap : Nat} (event : Finset (LowTable bound rounds cap))
    (table : RawTable bound rounds cap) :
    table ∈ rawEvent event ↔ (splitTable bound rounds cap table).2 ∈ event := by
  simp [rawEvent]

theorem raw_event_card {bound rounds cap : Nat} (event : Finset (LowTable bound rounds cap)) :
    (rawEvent event).card = Fintype.card (HighTable bound rounds cap) * event.card := by
  classical
  let split := splitTable bound rounds cap
  have product : rawEvent event =
      ((Finset.univ : Finset (HighTable bound rounds cap)).product event).map split.symm.toEmbedding := by
    ext table
    rw [mem_raw_event, Finset.mem_map]
    constructor
    · intro member
      exact ⟨split table, Finset.mem_product.mpr ⟨Finset.mem_univ _, member⟩,
        split.symm_apply_apply table⟩
    · rintro ⟨pair, member, rfl⟩
      change (split (split.symm pair)).2 ∈ event
      rw [split.apply_symm_apply]
      exact (Finset.mem_product.mp member).2
  rw [product, Finset.card_map, ← Finset.card_univ]
  exact Finset.card_product _ _

theorem raw_mass_bound {bound rounds cap : Nat} (bits : Nat) (event : Finset (LowTable bound rounds cap))
    (bounded : event.card * 2 ^ bits ≤ Fintype.card (LowTable bound rounds cap)) :
    (rawEvent event).card * 2 ^ bits ≤ Fintype.card (RawTable bound rounds cap) := by
  rw [Fintype.card_congr (splitTable bound rounds cap), Fintype.card_prod, raw_event_card, Nat.mul_assoc]
  exact Nat.mul_le_mul_left _ bounded

end Cryptopals.SEAEntryByteLaw
