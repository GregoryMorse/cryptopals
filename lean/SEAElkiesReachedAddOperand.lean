import SchoofPairProjective

set_option autoImplicit false

/-! A single typed index for the five zero-test operands in the hosts'
branch-ordered projective adder. The resulting certificates can be passed
directly to the reified source zero-test call. -/
namespace Cryptopals.SEAElkiesReachedAddOperand

open Polynomial SchoofTorsionRing SchoofPairProjective

inductive Kind where
  | leftZ | rightZ | crossX | crossY | leftY

noncomputable def operand {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F)) :
    Kind → Pair F[X]
  | .leftZ => left.z
  | .rightZ => right.z
  | .crossX => qcrossX psi f left right
  | .crossY => qcrossY psi f left right
  | .leftY => left.y

end Cryptopals.SEAElkiesReachedAddOperand
