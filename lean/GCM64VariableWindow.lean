import GCM64FiniteController

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Every validated window width, not just seventeen. Pad a short window
with zeros to reuse the proved literal running-XOR implementation. All
queried indices stay below the short window's own binary bound. -/
namespace Cryptopals.GCM64VariableWindow

open GCM64GrayScan GCM64HostGrayAccumulator GCM64PackedGrayWindow
open PackedBinaryIndependence GCM64PackedSignatureSpan

theorem sum_prefix {A : Type*} [AddCommMonoid A] {width total : Nat}
    (within : width ≤ total) (values : Fin width → A) :
    (∑ index : Fin total, if inside : index.val < width then values ⟨index.val, inside⟩ else 0) =
      ∑ index : Fin width, values index := by
  classical
  let selected : Finset (Fin total) := Finset.univ.filter (fun index => index.val < width)
  calc
    _ = ∑ index ∈ selected, if inside : index.val < width then values ⟨index.val, inside⟩ else 0 := by
      symm
      apply Finset.sum_subset (Finset.filter_subset _ _)
      intro index _ outside
      have beyond : ¬index.val < width := by simpa [selected] using outside
      simp [beyond]
    _ = ∑ index : Fin width, values index := by
      symm
      apply Finset.sum_bij (fun index _ => Fin.castLE within index)
      · intro index _
        simp [selected, index.isLt]
      · intro left _ right _ equal
        exact Fin.ext (congrArg (fun index : Fin total => index.val) equal)
      · intro index member
        have inside : index.val < width := (Finset.mem_filter.mp member).2
        exact ⟨⟨index.val, inside⟩, Finset.mem_univ _, Fin.ext rfl⟩
      · intro index _
        simp [index.isLt]

def padded {width : Nat} (basis : Fin width → Nat) : Fin 17 → Nat :=
  fun index => if inside : index.val < width then basis ⟨index.val, inside⟩ else 0

def chosen {width : Nat} (basis : Fin width → Nat) (selection : BitVec width) : BitVec 2176 :=
  selectedTweak (packedBasis (padded basis)) (selection.setWidth 17)

def emitted {width : Nat} (basis : Fin width → Nat) (index : Nat) : Nat :=
  hostNatTweak (padded basis) index

theorem padded_bounded {width : Nat} (basis : Fin width → Nat)
    (bounded : ∀ index, basis index < 2 ^ 2176) : ∀ index, padded basis index < 2 ^ 2176 := by
  intro index
  unfold padded
  split
  · exact bounded _
  · positivity

theorem chosen_zero {width : Nat} (basis : Fin width → Nat) : chosen basis 0 = 0 := by
  have zero : (0 : BitVec width).setWidth 17 = (0 : BitVec 17) := by
    exact BitVec.setWidth_zero 17 width
  rw [chosen, zero]
  exact selectedTweak_zero _

theorem chosen_xor {width : Nat} (basis : Fin width → Nat) (left right : BitVec width) :
    chosen basis (left ^^^ right) = chosen basis left ^^^ chosen basis right := by
  simp only [chosen, BitVec.setWidth_xor, selectedTweak_xor]

theorem chosen_signature_sum {width signatureWidth : Nat} (within : width ≤ 17)
    (basis : Fin width → Nat) (signature : BitVec 2176 → BitVec signatureWidth)
    (additive : ∀ left right, signature (left ^^^ right) = signature left ^^^ signature right)
    (zero : signature 0 = 0) (selection : BitVec width) :
    bits (signature (chosen basis selection)) =
      ∑ index : Fin width, bits selection index • bits (signature (BitVec.ofNat 2176 (basis index))) := by
  rw [chosen, signature_selected_sum _ signature additive zero]
  calc
    _ = ∑ index : Fin 17, if inside : index.val < width then
        bits selection ⟨index.val, inside⟩ • bits (signature (BitVec.ofNat 2176 (basis ⟨index.val, inside⟩)))
        else 0 := by
      apply Finset.sum_congr rfl
      intro index _
      by_cases inside : index.val < width
      · simp only [padded, packedBasis, inside, dite_true]
        rw [bits_coefficient, bits_coefficient, BitVec.getLsbD_setWidth]
        simp only [index.isLt, decide_true, Bool.true_and]
      · simp only [padded, packedBasis, inside, dite_false]
        change bits (selection.setWidth 17) index • bits (signature (0 : BitVec 2176)) = 0
        rw [zero, bits_zero, smul_zero]
    _ = _ := sum_prefix (A := Fin signatureWidth → ZMod 2) within
      (fun index => bits selection index • bits (signature (BitVec.ofNat 2176 (basis index))))

theorem chosen_signature_injective {width signatureWidth : Nat} (within : width ≤ 17)
    (basis : Fin width → Nat) (signature : BitVec 2176 → BitVec signatureWidth)
    (additive : ∀ left right, signature (left ^^^ right) = signature left ^^^ signature right)
    (zero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (BitVec.ofNat 2176 (basis index))))) :
    Function.Injective (fun selection => signature (chosen basis selection)) := by
  intro left right equal
  dsimp only at equal
  apply bits_injective width
  funext index
  apply independent.eq_coords_of_eq (i := index)
  rw [← chosen_signature_sum within basis signature additive zero,
    ← chosen_signature_sum within basis signature additive zero, equal]

theorem chosen_signature_nonzero {width signatureWidth : Nat} (within : width ≤ 17)
    (basis : Fin width → Nat) (signature : BitVec 2176 → BitVec signatureWidth)
    (additive : ∀ left right, signature (left ^^^ right) = signature left ^^^ signature right)
    (zero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (BitVec.ofNat 2176 (basis index)))))
    (selection : BitVec width) (nonzero : selection ≠ 0) : signature (chosen basis selection) ≠ 0 := by
  intro collapsed
  apply nonzero
  apply chosen_signature_injective within basis signature additive zero independent
  simpa only [chosen_zero, zero] using collapsed

theorem lift_encode {width : Nat} (within : width ≤ 17) (selection : BitVec width) :
    GCMGray.encode (selection.setWidth 17) = (GCMGray.encode selection).setWidth 17 := by
  have bound : selection.toNat < 2 ^ 17 :=
    selection.isLt.trans_le (Nat.pow_le_pow_right (by decide) within)
  have encodedBound : (GCMGray.encode selection).toNat < 2 ^ 17 :=
    (GCMGray.encode selection).isLt.trans_le (Nat.pow_le_pow_right (by decide) within)
  apply BitVec.eq_of_toNat_eq
  simp only [GCMGray.encode, BitVec.toNat_xor, BitVec.toNat_ushiftRight,
    BitVec.toNat_setWidth, Nat.mod_eq_of_lt bound]
  exact (Nat.mod_eq_of_lt encodedBound).symm

theorem emitted_eq_chosen {width : Nat} (within : width ≤ 17) (basis : Fin width → Nat)
    (index : Nat) (bound : index < 2 ^ width) :
    BitVec.ofNat 2176 (emitted basis index) = chosen basis (GCMGray.encode (BitVec.ofNat width index)) := by
  have largeBound : index < 2 ^ 17 := bound.trans_le (Nat.pow_le_pow_right (by decide) within)
  have lift : (BitVec.ofNat width index).setWidth 17 = BitVec.ofNat 17 index := by
    apply BitVec.eq_of_toNat_eq
    simp [BitVec.toNat_setWidth, Nat.mod_eq_of_lt bound]
  rw [emitted, host_nat_eq_selected _ index largeBound, chosen, ← lift_encode within, lift]

theorem emitted_bounded {width : Nat} (basis : Fin width → Nat)
    (bounded : ∀ index, basis index < 2 ^ 2176) (index : Nat) : emitted basis index < 2 ^ 2176 :=
  host_nat_bounded (padded basis) (padded_bounded basis bounded) index

theorem host_access_within {width : Nat} (within : width ≤ 17) (index : Nat)
    (positive : 0 < index) (bound : index < 2 ^ width) :
    hostLowbitIndex (BitVec.ofNat 17 index) < width := by
  have larger : index < 2 ^ 17 := bound.trans_le (Nat.pow_le_pow_right (by decide) within)
  have nonzero : BitVec.ofNat 17 index ≠ 0 := by
    intro zero
    have decoded := congrArg BitVec.toNat zero
    change index % 2 ^ 17 = 0 at decoded
    rw [Nat.mod_eq_of_lt larger] at decoded
    omega
  rw [host_lowbit_index_eq_ctz _ nonzero]
  have on := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
  by_contra beyond
  have numerical : index < 2 ^ (BitVec.ofNat 17 index).ctz.toNat :=
    bound.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  rw [BitVec.getLsbD_ofNat] at on
  simp [Nat.testBit_eq_false_of_lt numerical] at on

def shortRunning {width : Nat} (basis : Fin width → Nat) : Nat → Nat
  | 0 => 0
  | index + 1 =>
    let position := hostLowbitIndex (BitVec.ofNat 17 (index + 1))
    if inside : position < width then shortRunning basis index ^^^ basis ⟨position, inside⟩
    else shortRunning basis index

theorem emitted_eq_short_running {width : Nat} (within : width ≤ 17) (basis : Fin width → Nat)
    (index : Nat) (bound : index < 2 ^ width) : emitted basis index = shortRunning basis index := by
  induction index with
  | zero => rfl
  | succ index ih =>
    have before : index < 2 ^ width := by omega
    have inside := host_access_within within (index + 1) (by omega) bound
    have large : hostLowbitIndex (BitVec.ofNat 17 (index + 1)) < 17 := lt_of_lt_of_le inside within
    have atIndex : padded basis (Fin.ofNat 17 (hostLowbitIndex (BitVec.ofNat 17 (index + 1)))) =
        basis ⟨hostLowbitIndex (BitVec.ofNat 17 (index + 1)), inside⟩ := by
      simp [padded, Nat.mod_eq_of_lt large, inside]
    change emitted basis index ^^^ padded basis (Fin.ofNat 17 (hostLowbitIndex (BitVec.ofNat 17 (index + 1)))) = _
    rw [ih before, atIndex]
    simp only [shortRunning, inside, dite_true]

theorem kernel_choice {width remaining : Nat} (more : remaining < width)
    (basis : Fin width → Nat) (tag : BitVec 2176 → BitVec remaining)
    (additive : ∀ left right, tag (left ^^^ right) = tag left ^^^ tag right) :
    ∃ selection : BitVec width, selection ≠ 0 ∧ tag (chosen basis selection) = 0 := by
  let observed : Fin (2 ^ width) → Fin (2 ^ remaining) :=
    fun index => (tag (chosen basis (BitVec.ofFin index))).toFin
  have smaller : Fintype.card (Fin (2 ^ remaining)) < Fintype.card (Fin (2 ^ width)) := by
    simp only [Fintype.card_fin]
    exact Nat.pow_lt_pow_right (by decide) more
  obtain ⟨leftIndex, rightIndex, different, same⟩ := Fintype.exists_ne_map_eq_of_card_lt observed smaller
  let left := BitVec.ofFin leftIndex
  let right := BitVec.ofFin rightIndex
  have distinct : left ≠ right := by
    intro equal
    exact different (by simpa [left, right] using congrArg BitVec.toFin equal)
  have equalTag : tag (chosen basis left) = tag (chosen basis right) := BitVec.eq_of_toFin_eq same
  refine ⟨left ^^^ right, fun zero => distinct (BitVec.xor_eq_zero_iff.mp zero), ?_⟩
  rw [chosen_xor, additive, equalTag, BitVec.xor_self]
  rfl

theorem gray_witness {width remaining : Nat} (within : width ≤ 17) (more : remaining < width)
    (basis : Fin width → Nat) (tag : BitVec 2176 → BitVec remaining)
    (additive : ∀ left right, tag (left ^^^ right) = tag left ^^^ tag right) :
    ∃ index, 0 < index ∧ index < 2 ^ width ∧
      tag (BitVec.ofNat 2176 (emitted basis index)) = 0 := by
  obtain ⟨selection, nonzero, accepted⟩ := kernel_choice more basis tag additive
  obtain ⟨encoded, positive, equal⟩ := GCMGray.every_nonzero_selection_is_enumerated selection nonzero
  refine ⟨encoded.toNat, BitVec.toNat_pos_of_ne_zero positive, encoded.isLt, ?_⟩
  rw [emitted_eq_chosen within basis _ encoded.isLt]
  have back : BitVec.ofNat width encoded.toNat = encoded := by
    apply BitVec.eq_of_toNat_eq
    exact Nat.mod_eq_of_lt encoded.isLt
  rw [back, equal]
  exact accepted

theorem positive_emitted_signature {width signatureWidth : Nat} (within : width ≤ 17)
    (basis : Fin width → Nat) (signature : BitVec 2176 → BitVec signatureWidth)
    (additive : ∀ left right, signature (left ^^^ right) = signature left ^^^ signature right)
    (zero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (BitVec.ofNat 2176 (basis index)))))
    (index : Nat) (positive : 0 < index) (bound : index < 2 ^ width) :
    signature (BitVec.ofNat 2176 (emitted basis index)) ≠ 0 := by
  rw [emitted_eq_chosen within basis index bound]
  apply chosen_signature_nonzero within basis signature additive zero independent
  intro zero
  have decoded := congrArg BitVec.toNat (GCMGray.encode_kernel_zero _ zero)
  change index % 2 ^ width = 0 at decoded
  rw [Nat.mod_eq_of_lt bound] at decoded
  omega

def search {width : Nat} (basis : Fin width → Nat) (observe : Nat → Bool) : FiniteFirstAccepted.Result :=
  FiniteFirstAccepted.search (fun index => observe (emitted basis index)) 1 (2 ^ width - 1)

theorem first_accepted {width remaining signatureWidth : Nat} (within : width ≤ 17)
    (more : remaining < width) (basis : Fin width → Nat)
    (tag : BitVec 2176 → BitVec remaining)
    (tagAdditive : ∀ left right, tag (left ^^^ right) = tag left ^^^ tag right)
    (signature : BitVec 2176 → BitVec signatureWidth)
    (signatureAdditive : ∀ left right, signature (left ^^^ right) = signature left ^^^ signature right)
    (signatureZero : signature 0 = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => bits (signature (BitVec.ofNat 2176 (basis index)))))
    (observe : Nat → Bool)
    (meaning : ∀ index, 0 < index → index < 2 ^ width →
      (observe (emitted basis index) = true ↔ tag (BitVec.ofNat 2176 (emitted basis index)) = 0)) :
    ∃ index, (search basis observe).answer = some index ∧
      0 < index ∧ index < 2 ^ width ∧
      (search basis observe).queries = index ∧ index ≤ 131071 ∧
      observe (emitted basis index) = true ∧ signature (BitVec.ofNat 2176 (emitted basis index)) ≠ 0 := by
  obtain ⟨witness, positive, bound, accepted⟩ := gray_witness within more basis tag tagAdditive
  have powerPositive : 0 < 2 ^ width := Nat.two_pow_pos width
  have observed := (meaning witness positive bound).mpr accepted
  obtain ⟨index, result⟩ := FiniteFirstAccepted.finds_of_witness
    (fun index => observe (emitted basis index)) 1 (2 ^ width - 1) witness (by omega) (by omega) observed
  have sound := FiniteFirstAccepted.answer_sound _ 1 (2 ^ width - 1) index result
  have calls := FiniteFirstAccepted.some_query_count _ 1 (2 ^ width - 1) index result
  have positiveIndex : 0 < index := by omega
  have inside : index < 2 ^ width := by omega
  have powerCap : 2 ^ width ≤ 131072 := Nat.pow_le_pow_right (by decide) within
  refine ⟨index, result, positiveIndex, inside, ?_, by omega, sound.2.2, ?_⟩
  · change (search basis observe).queries = _ at calls
    omega
  · exact positive_emitted_signature within basis signature signatureAdditive signatureZero independent index positiveIndex inside

end Cryptopals.GCM64VariableWindow
