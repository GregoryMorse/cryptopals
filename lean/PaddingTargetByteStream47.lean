import PaddingTargetedJoint47
import FixedWidthUnsignedBytes

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingTargetByteStream47

open Cryptopals.PaddingTargetedJoint47
open Cryptopals.FiniteCandidateTargetedReadout
open Cryptopals.FixedWidthUnsignedBytes

abbrev prefixWidth (width : Nat) : Int := (256 ^ width : Nat)

noncomputable instance blockFintype (width : Nat) : Fintype (Block width) :=
  Fintype.ofEquiv (Fin (256 ^ width)) (blockEquiv width).symm

def blockTargetEquiv (width : Nat) :
    Block width ≃ Fin (prefixWidth width).toNat := by
  simpa only [prefixWidth, Int.toNat_natCast] using blockEquiv width

abbrev ByteStream (width trials : Nat) := Fin trials → Block width

def streamTargetEquiv (width trials : Nat) :
    ByteStream width trials ≃ (Fin trials → Fin (prefixWidth width).toNat) where
  toFun stream index := blockTargetEquiv width (stream index)
  invFun targets index := (blockTargetEquiv width).symm (targets index)
  left_inv stream := funext (fun index => (blockTargetEquiv width).left_inv (stream index))
  right_inv targets := funext (fun index => (blockTargetEquiv width).right_inv (targets index))

theorem byte_stream_card (width trials : Nat) :
    Fintype.card (ByteStream width trials) = (256 ^ width) ^ trials := by
  have blockCard : Fintype.card (Block width) = 256 ^ width := by
    simpa only [Fintype.card_fin] using Fintype.card_congr (blockEquiv width)
  simp only [ByteStream, Fintype.card_fun, Fintype.card_fin, blockCard]

noncomputable def byteTerminalFailure (width population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population)) :
    Finset (ByteStream width (targetedTrials candidates.card)) := by
  classical
  exact Finset.univ.filter (fun stream =>
    streamTargetEquiv width (targetedTrials candidates.card) stream ∈
      terminalFailure (prefixWidth width) population actual inverses candidates)

theorem byte_terminal_failure_count_129 (width population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ prefixWidth width)
    (even : prefixWidth width % 2 = 0)
    (wide : 6 * prefixWidth width ≤ (population : Int))
    (actualMember : actual ∈ candidates)
    (inverseLaws : ∀ rival ∈ candidates,
      ((rival.val : Int) * inverses rival) % (population : Int) = 1) :
    (byteTerminalFailure width population actual inverses candidates).card *
      2 ^ 129 ≤ (256 ^ width) ^ targetedTrials candidates.card := by
  classical
  let trials := targetedTrials candidates.card
  let sourceEquiv := streamTargetEquiv width trials
  let bad := terminalFailure (prefixWidth width) population actual inverses candidates
  have imageEq :
      (byteTerminalFailure width population actual inverses candidates).image
        sourceEquiv = bad := by
    ext targets
    constructor
    · intro member
      obtain ⟨stream, fromBytes, rfl⟩ := Finset.mem_image.mp member
      exact (Finset.mem_filter.mp fromBytes).2
    · intro member
      refine Finset.mem_image.mpr ⟨sourceEquiv.symm targets, ?_, by simp⟩
      exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, by
        change sourceEquiv (sourceEquiv.symm targets) ∈ bad
        simpa using member⟩
  have injective : ∀ first ∈ byteTerminalFailure width population actual inverses
      candidates, ∀ second ∈ byteTerminalFailure width population actual inverses
      candidates, sourceEquiv first = sourceEquiv second → first = second := by
    intro first _ second _ equal
    exact sourceEquiv.injective equal
  have sameCard :
      (byteTerminalFailure width population actual inverses candidates).card =
        bad.card := by
    rw [← imageEq, Finset.card_image_iff.mpr injective]
  rw [sameCard]
  simpa only [prefixWidth, Int.toNat_natCast] using
    terminal_failure_count_129 (prefixWidth width) population actual inverses
      candidates largeB even wide actualMember inverseLaws

theorem byte_terminal_failure_fraction_129 (width population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ prefixWidth width)
    (even : prefixWidth width % 2 = 0)
    (wide : 6 * prefixWidth width ≤ (population : Int))
    (actualMember : actual ∈ candidates)
    (inverseLaws : ∀ rival ∈ candidates,
      ((rival.val : Int) * inverses rival) % (population : Int) = 1) :
    ((byteTerminalFailure width population actual inverses candidates).card : ℚ) /
      Fintype.card (ByteStream width (targetedTrials candidates.card)) ≤
        (1 : ℚ) / 2 ^ 129 := by
  have counted := byte_terminal_failure_count_129 width population actual
    inverses candidates largeB even wide actualMember inverseLaws
  rw [byte_stream_card]
  have sourcePositive : (0 : ℚ) <
      (((256 ^ width) ^ targetedTrials candidates.card : Nat) : ℚ) :=
    Nat.cast_pos.mpr (pow_pos
      (pow_pos (by decide : 0 < (256 : Nat)) width) _)
  apply (div_le_div_iff₀ sourcePositive (pow_pos (by decide : (0 : ℚ) < 2) 129)).mpr
  simpa only [one_mul, Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat] using
    (Nat.cast_le (α := ℚ)).mpr counted

end Cryptopals.PaddingTargetByteStream47
