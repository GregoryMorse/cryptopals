import GCM64PackedGrayWindow

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The Challenge 64 hosts visit nonzero Gray choices by maintaining one
running XOR accumulator.  This source-shaped recurrence proves that the
accumulator at each bounded index is the mathematically selected 17-way
combination, so the existing complete-scan theorem applies to that loop. -/
namespace Cryptopals.GCM64HostGrayAccumulator

open Cryptopals.GCM64GrayScan
open Cryptopals.GCMGray
open Cryptopals.GCM64PackedGrayWindow

def hostLowbitIndex (selection : BitVec 17) : Nat :=
  Nat.log2 (selection &&& -selection).toNat

/-- For a positive 17-bit loop index, Python's lowest-set-bit
`bit_length()-1` and the C# trailing-zero count select the same bit. -/
theorem host_lowbit_index_eq_ctz (selection : BitVec 17)
    (nonzero : selection ≠ 0) :
    hostLowbitIndex selection = selection.ctz.toNat := by
  have ctzBound : selection.ctz.toNat < 17 :=
    (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  have powerBound : 2 ^ selection.ctz.toNat < 2 ^ 17 :=
    Nat.pow_lt_pow_right (by decide) ctzBound
  unfold hostLowbitIndex
  rw [lowbit_is_ctz_bit selection nonzero]
  have shifted :
      (((1 : BitVec 17) <<< selection.ctz.toNat)).toNat =
        2 ^ selection.ctz.toNat := by
    simpa [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq] using
      (Nat.mod_eq_of_lt powerBound)
  rw [shifted, Nat.log2_two_pow]

def hostTweak (basis : Fin 17 → BitVec 2176) : Nat → BitVec 2176
  | 0 => 0
  | index + 1 =>
      let selection := BitVec.ofNat 17 (index + 1)
      hostTweak basis index ^^^
        basis (Fin.ofNat 17 (hostLowbitIndex selection))

theorem host_tweak_eq_selected (basis : Fin 17 → BitVec 2176)
    (index : Nat) (within : index < 2 ^ 17) :
    hostTweak basis index =
      selectedTweak basis (encode (BitVec.ofNat 17 index)) := by
  induction index with
  | zero =>
      simpa [hostTweak, encode] using (selectedTweak_zero basis).symm
  | succ index ih =>
      have before : index < 2 ^ 17 := by omega
      have nonzero : BitVec.ofNat 17 (index + 1) ≠ 0 := by
        intro zero
        have value := congrArg BitVec.toNat zero
        simp [BitVec.toNat_ofNat] at value
        omega
      have predecessor :
          BitVec.ofNat 17 (index + 1) - 1 =
            BitVec.ofNat 17 index := by
        rw [BitVec.ofNat_add]
        simpa using BitVec.add_sub_cancel
          (BitVec.ofNat 17 index) (1 : BitVec 17)
      have ctzBound : (BitVec.ofNat 17 (index + 1)).ctz.toNat < 17 :=
        (BitVec.ctz_lt_iff_ne_zero
          (x := BitVec.ofNat 17 (index + 1))).mpr nonzero
      have atIndex :
          Fin.ofNat 17
              (hostLowbitIndex (BitVec.ofNat 17 (index + 1))) =
            ⟨(BitVec.ofNat 17 (index + 1)).ctz.toNat, ctzBound⟩ := by
        apply Fin.ext
        simp [host_lowbit_index_eq_ctz _ nonzero,
          Nat.mod_eq_of_lt ctzBound]
      simp only [hostTweak]
      rw [ih before]
      rw [atIndex]
      have step := selectedTweak_gray_step basis
        (BitVec.ofNat 17 (index + 1)) nonzero
      rw [predecessor] at step
      exact step.symm

def hostNatTweak (basis : Fin 17 → Nat) : Nat → Nat
  | 0 => 0
  | index + 1 =>
      let selection := BitVec.ofNat 17 (index + 1)
      hostNatTweak basis index ^^^
        basis (Fin.ofNat 17 (hostLowbitIndex selection))

theorem host_nat_cast (basis : Fin 17 → Nat) (index : Nat) :
    BitVec.ofNat 2176 (hostNatTweak basis index) =
      hostTweak (fun choice => BitVec.ofNat 2176 (basis choice)) index := by
  induction index with
  | zero => rfl
  | succ index ih =>
      simp [hostNatTweak, hostTweak, ih]

theorem host_nat_bounded (basis : Fin 17 → Nat)
    (bounded : ∀ choice, basis choice < 2 ^ 2176)
    (index : Nat) : hostNatTweak basis index < 2 ^ 2176 := by
  induction index with
  | zero => positivity
  | succ index ih =>
      simp only [hostNatTweak]
      exact Nat.xor_lt_two_pow ih (bounded _)

theorem host_nat_eq_selected (basis : Fin 17 → Nat)
    (index : Nat) (within : index < 2 ^ 17) :
    BitVec.ofNat 2176 (hostNatTweak basis index) =
      selectedTweak (packedBasis basis)
        (encode (BitVec.ofNat 17 index)) := by
  rw [host_nat_cast, host_tweak_eq_selected _ index within]
  rfl

/-- The actual running accumulator reaches the accepted, rank-advancing
combination at a host scan index within its 131,071-query budget. -/
theorem host_accumulator_reaches_progress {candidateCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → Cryptopals.GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => Cryptopals.GF128Rabin.wordToField (candidates index)))
    (actual : Cryptopals.GF128Bit.Word)
    (actualInSpan : Cryptopals.GF128Rabin.wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun index =>
          Cryptopals.GF128Rabin.wordToField (candidates index)))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin candidateCount × Fin 32,
        (∀ choice, tweaks choice < 2 ^ 2176) ∧
        ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
          let selected := hostTweak
            (Cryptopals.GCM64PackedGrayWindow.packedBasis tweaks) index
          packedRows (fullRows actual) selected = 0 ∧
          packedRows (publicRows candidates slots) selected ≠ 0 := by
  obtain ⟨tweaks, slots, bounded, index, positive, cap, accepted, progress⟩ :=
    universal_packed_gray_full_tag_progress atLeastTwo candidates
      independent actual actualInSpan
  have within : index < 2 ^ 17 := by omega
  refine ⟨tweaks, slots, bounded, index, positive, cap, ?_, ?_⟩
  · simpa only [host_tweak_eq_selected _ index within] using accepted
  · simpa only [host_tweak_eq_selected _ index within] using progress

/-- The bounded nonnegative integer XOR accumulator used by both hosts has
an admissible, accepted and rank-advancing result within one 17-bit scan. -/
theorem host_nat_accumulator_reaches_progress {candidateCount : Nat}
    (atLeastTwo : 2 ≤ candidateCount)
    (candidates : Fin candidateCount → Cryptopals.GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun index => Cryptopals.GF128Rabin.wordToField (candidates index)))
    (actual : Cryptopals.GF128Bit.Word)
    (actualInSpan : Cryptopals.GF128Rabin.wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun index =>
          Cryptopals.GF128Rabin.wordToField (candidates index)))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin candidateCount × Fin 32,
        (∀ choice, tweaks choice < 2 ^ 2176) ∧
        ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
          0 < hostNatTweak tweaks index ∧
          hostNatTweak tweaks index < 2 ^ 2176 ∧
          let selected := BitVec.ofNat 2176 (hostNatTweak tweaks index)
          packedRows (fullRows actual) selected = 0 ∧
          packedRows (publicRows candidates slots) selected ≠ 0 := by
  obtain ⟨tweaks, slots, bounded, index, positive, cap, accepted, progress⟩ :=
    universal_packed_gray_full_tag_progress atLeastTwo candidates
      independent actual actualInSpan
  have within : index < 2 ^ 17 := by omega
  have selected : BitVec.ofNat 2176 (hostNatTweak tweaks index) =
      selectedTweak (packedBasis tweaks)
        (encode (BitVec.ofNat 17 index)) :=
    host_nat_eq_selected tweaks index within
  have nonzero : hostNatTweak tweaks index ≠ 0 := by
    intro zero
    have atZero :
        packedRows (publicRows candidates slots)
          (BitVec.ofNat 2176 (hostNatTweak tweaks index)) = 0 := by
      simpa [zero] using packedRows_zero (publicRows candidates slots)
    rw [selected] at atZero
    exact progress atZero
  refine ⟨tweaks, slots, bounded, index, positive, cap,
    Nat.pos_of_ne_zero nonzero, host_nat_bounded tweaks bounded index,
    ?_, ?_⟩
  · simpa only [selected] using accepted
  · simpa only [selected] using progress

end Cryptopals.GCM64HostGrayAccumulator
