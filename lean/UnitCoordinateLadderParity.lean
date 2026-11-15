import ProjectiveIntegerLadder

set_option autoImplicit false

/-! A full scalar-bit proof for the actual u=1 x-only ladder. Its coordinate
is exactly scalar parity, with all zero/infinity and repeated-order cases. -/
namespace Cryptopals.UnitCoordinateLadderParity

open Cryptopals.MontgomeryLadder

variable {K : Type*} [Field K]

def Axis (point : K × K) : Prop :=
  (point.1 = 0 ∧ point.2 ≠ 0) ∨ (point.1 ≠ 0 ∧ point.2 = 0)

def Diagonal (point : K × K) : Prop := point.1 = point.2 ∧ point.1 ≠ 0

def Shape (decoded : Nat) (state : (K × K) × (K × K)) : Prop :=
  if decoded % 2 = 0 then Axis state.1 ∧ Diagonal state.2
  else Diagonal state.1 ∧ Axis state.2

theorem double_axis (coefficient : K) (point : K × K) (axis : Axis point) :
    Axis (doubleXZ coefficient point) := by
  rcases point with ⟨x,z⟩
  change (x = 0 ∧ z ≠ 0) ∨ (x ≠ 0 ∧ z = 0) at axis
  rcases axis with ⟨zero,nonzero⟩ | ⟨nonzero,zero⟩
  · right
    simp [doubleXZ, zero, nonzero]
  · right
    simp [doubleXZ, zero, nonzero]

theorem double_diagonal (coefficient : K) (fourNonzero : (4 : K) ≠ 0)
    (regular : coefficient+2 ≠ 0) (point : K × K) (diagonal : Diagonal point) :
    Axis (doubleXZ coefficient point) := by
  rcases point with ⟨x,z⟩
  change x = z ∧ x ≠ 0 at diagonal
  obtain ⟨same,nonzero⟩ := diagonal
  subst z
  left
  constructor
  · simp [doubleXZ]
  · have value : (doubleXZ coefficient (x,x)).2 = 4*(coefficient+2)*x^4 := by
      dsimp [doubleXZ]
      ring
    rw [value]
    exact mul_ne_zero (mul_ne_zero fourNonzero regular) (pow_ne_zero 4 nonzero)

theorem add_axis_diagonal (left right : K × K) (axis : Axis left) (diagonal : Diagonal right) :
    Diagonal (differentialAddXZ 1 left right) := by
  rcases left with ⟨x,z⟩
  rcases right with ⟨s,t⟩
  change s = t ∧ s ≠ 0 at diagonal
  change (x = 0 ∧ z ≠ 0) ∨ (x ≠ 0 ∧ z = 0) at axis
  obtain ⟨rfl,diagonalNonzero⟩ := diagonal
  rcases axis with ⟨zero,nonzero⟩ | ⟨nonzero,zero⟩ <;>
    simp [Diagonal, differentialAddXZ, zero, nonzero, diagonalNonzero]

theorem add_diagonal_axis (left right : K × K) (diagonal : Diagonal left) (axis : Axis right) :
    Diagonal (differentialAddXZ 1 left right) := by
  rw [differentialAddXZ_comm]
  exact add_axis_diagonal right left axis diagonal

theorem step_shape (coefficient : K) (fourNonzero : (4 : K) ≠ 0)
    (regular : coefficient+2 ≠ 0) (decoded : Nat) (state : (K × K) × (K × K))
    (shape : Shape decoded state) (bit : Bool) :
    Shape (extendPrefix decoded bit) (ladderStepHost coefficient 1 bit state) := by
  have evenStep : extendPrefix decoded false % 2 = 0 := by simp [extendPrefix,bitValue]
  have oddStep : extendPrefix decoded true % 2 = 1 := by simp [extendPrefix,bitValue]
  by_cases even : decoded % 2 = 0
  · have axes : Axis state.1 ∧ Diagonal state.2 := by simpa only [Shape,even,ite_true] using shape
    cases bit
    · simp only [Shape,evenStep,ite_true]
      exact ⟨double_axis coefficient state.1 axes.1, add_axis_diagonal state.1 state.2 axes.1 axes.2⟩
    · simp only [Shape,oddStep]
      exact ⟨add_diagonal_axis state.2 state.1 axes.2 axes.1,
        double_diagonal coefficient fourNonzero regular state.2 axes.2⟩
  · have axes : Diagonal state.1 ∧ Axis state.2 := by simpa only [Shape,even,ite_false] using shape
    cases bit
    · simp only [Shape,evenStep,ite_true]
      exact ⟨double_diagonal coefficient fourNonzero regular state.1 axes.1,
        add_diagonal_axis state.1 state.2 axes.1 axes.2⟩
    · simp only [Shape,oddStep]
      exact ⟨add_axis_diagonal state.2 state.1 axes.2 axes.1, double_axis coefficient state.2 axes.2⟩

theorem fold_shape (coefficient : K) (fourNonzero : (4 : K) ≠ 0)
    (regular : coefficient+2 ≠ 0) (bits : List Bool) (decoded : Nat)
    (state : (K × K) × (K × K)) (shape : Shape decoded state) :
    Shape (bits.foldl extendPrefix decoded)
      (bits.foldl (fun current bit => ladderStepHost coefficient 1 bit current) state) := by
  induction bits generalizing decoded state with
  | nil => exact shape
  | cons bit rest ih =>
      exact ih _ _ (step_shape coefficient fourNonzero regular decoded state shape bit)

theorem run_shape (coefficient : K) (fourNonzero : (4 : K) ≠ 0)
    (regular : coefficient+2 ≠ 0) (scalar width : Nat) (bounded : scalar < 2^width) :
    Shape scalar (hostLadderState coefficient 1 scalar width) := by
  have initial : Shape 0 (((1 : K),0),(1,1)) := by simp [Shape,Axis,Diagonal]
  simpa only [hostLadderState,decode_msbBits_of_lt scalar width bounded] using
    fold_shape coefficient fourNonzero regular (msbBits scalar width) 0 ((1,0),(1,1)) initial

theorem axis_decoder [Fintype K] (large : 2 < Fintype.card K)
    (point : K × K) (axis : Axis point) : hostProjectiveX point = 0 := by
  rcases axis with ⟨zero,nonzero⟩ | ⟨nonzero,zero⟩
  · simp [hostProjectiveX,zero]
  · have positive : Fintype.card K-2 ≠ 0 := by omega
    simp [hostProjectiveX,zero,positive]

theorem diagonal_decoder [Fintype K] (large : 2 < Fintype.card K)
    (point : K × K) (diagonal : Diagonal point) : hostProjectiveX point = 1 := by
  have zNonzero : point.2 ≠ 0 := diagonal.1 ▸ diagonal.2
  rw [hostProjectiveX,finite_field_pow_card_sub_two_eq_inv large point.2 zNonzero,diagonal.1]
  exact mul_inv_cancel₀ zNonzero

theorem field_ladder_parity [Fintype K] (large : 2 < Fintype.card K)
    (coefficient : K) (fourNonzero : (4 : K) ≠ 0) (regular : coefficient+2 ≠ 0)
    (scalar width : Nat) (bounded : scalar < 2^width) :
    hostLadderX coefficient 1 scalar width = (scalar % 2 : Nat) := by
  have shape := run_shape coefficient fourNonzero regular scalar width bounded
  by_cases even : scalar % 2 = 0
  · have shapes : Axis (hostLadderState coefficient 1 scalar width).1 ∧
        Diagonal (hostLadderState coefficient 1 scalar width).2 :=
      by simpa only [Shape,even,ite_true] using shape
    simpa only [hostLadderX,even,Nat.cast_zero] using axis_decoder large _ shapes.1
  · have one : scalar % 2 = 1 := by omega
    have shapes : Diagonal (hostLadderState coefficient 1 scalar width).1 ∧
        Axis (hostLadderState coefficient 1 scalar width).2 :=
      by simpa only [Shape,even,ite_false] using shape
    simpa only [hostLadderX,one,Nat.cast_one] using diagonal_decoder large _ shapes.1

theorem integer_ladder_parity (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (coefficient : Int) (regular : (coefficient : ZMod p)+2 ≠ 0)
    (scalar width : Nat) (bounded : scalar < 2^width) :
    Cryptopals.ProjectiveIntegerLadder.ladder p coefficient 1 scalar width = scalar % 2 := by
  have fourNonzero : (4 : ZMod p) ≠ 0 := by
    have twoNonzero : (2 : ZMod p) ≠ 0 := by
      intro zero
      have castZero : ((2 : Nat) : ZMod p) = 0 := by simpa using zero
      have values := congrArg ZMod.val castZero
      rw [ZMod.val_natCast,Nat.mod_eq_of_lt large,ZMod.val_zero] at values
      omega
    simpa only [show (4 : ZMod p) = 2*2 by ring] using mul_ne_zero twoNonzero twoNonzero
  have field := field_ladder_parity (K := ZMod p) (by simpa using large)
    (coefficient : ZMod p) fourNonzero regular scalar width bounded
  have value := congrArg ZMod.val field
  rw [ZMod.val_natCast,Nat.mod_eq_of_lt (by omega : scalar % 2 < p)] at value
  exact (Cryptopals.ProjectiveIntegerLadder.ladder_value p coefficient 1 scalar width).trans
    (by simpa only [Int.cast_one] using value)

end Cryptopals.UnitCoordinateLadderParity
