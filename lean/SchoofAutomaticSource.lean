import SchoofAuxiliaryPrefix

/-! A curve-coefficient-only source point counter. Exact bounded prime
search, manually generated coefficients, source recovery and manual CRT
compose without a supplied order, residue list or geometry callback. -/
namespace Cryptopals.SchoofAutomaticSource

open Cryptopals.SchoofAuxiliaryPrefix
open Cryptopals.SchoofGeneralSource
open Cryptopals.SchoofPreparedHost
open Cryptopals.QuadraticTwistCount

noncomputable def count (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) : Option Int := do
  let steps ← auxiliaryPrefix p
  recoverOrder (K := K) backend p a b largeField steps

theorem count_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) :
    count (K := K) backend p a b largeField =
      some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  obtain ⟨steps, returned, coprime, wide, _⟩ := prefix_correct p
  rw [count, returned]
  change recoverOrder (K := K) backend p a b largeField steps = _
  exact recover_order_correct (K := K) backend p a b largeField steps coprime wide

theorem language_models_agree (p : Nat) [Fact (Nat.Prime p)]
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) :
    count (K := K) .python p a b largeField = count (K := K) .csharp p a b largeField := by
  exact (count_correct (K := K) .python p a b largeField).trans
    (count_correct (K := K) .csharp p a b largeField).symm

/-- Close the geometric extension internally; callers supply only valid
prime-field curve inputs, without an algebraically closed field witness. -/
noncomputable def countCanonical (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) : Option Int := by
  classical
  exact count (K := AlgebraicClosure (ZMod p)) backend p a b largeField

theorem canonical_count_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) :
    countCanonical backend p a b largeField =
      some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  classical
  exact count_correct (K := AlgebraicClosure (ZMod p)) backend p a b largeField

end Cryptopals.SchoofAutomaticSource
