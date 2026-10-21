import SEAElkiesLinearBaseChange

set_option autoImplicit false

/-! The Elkies kernel checker advances `current := current + point` after
each visit. This is distinct from the binary scalar loop used elsewhere. -/
namespace Cryptopals.SEAElkiesIncrementalBaseChange

open Polynomial SchoofPairProjective SEAElkiesProjectiveBaseChange

noncomputable def qincrement
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (base : RawPoint (K := F)) :
    Nat → RawPoint (K := F)
  | 0 => base
  | steps + 1 => qaddHost psi f a (qincrement psi f a base steps) base

noncomputable def VisitedIncremental
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (base : RawPoint (K := F)) : Nat → Prop
  | 0 => True
  | steps + 1 => VisitedIncremental psi f a base steps ∧
      VisitedAdd psi f (qincrement psi f a base steps) base

noncomputable def certifiedIncrement
    {E : Type*} [Field E] [DecidableEq E] (a b : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (base : Cryptopals.SchoofProjectiveScale.Certified a b) :
    Nat → Cryptopals.SchoofProjectiveScale.Certified a b
  | 0 => base
  | steps + 1 => Cryptopals.SchoofProjectiveScale.add twoNonzero
      (certifiedIncrement a b twoNonzero base steps) base

theorem decoded_certifiedIncrement
    {E : Type*} [Field E] [DecidableEq E] (a b : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (base : Cryptopals.SchoofProjectiveScale.Certified a b)
    (steps : Nat) :
    Cryptopals.SchoofProjectiveScale.decoded
      (certifiedIncrement a b twoNonzero base steps) =
      (steps + 1) • Cryptopals.SchoofProjectiveScale.decoded base := by
  induction steps with
  | zero => simp [certifiedIncrement]
  | succ steps ih =>
      rw [certifiedIncrement,
        Cryptopals.SchoofProjectiveScale.decoded_add, ih]
      simp [add_nsmul]

theorem fieldSpecializeHom_qincrement_visited
    {F E : Type*} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (base : RawPoint (K := F))
    (certifiedBase : Cryptopals.SchoofProjectiveScale.Certified (hom a) (hom b))
    (baseMeaning : fieldSpecializeHom hom x y base = certifiedBase.raw)
    (steps : Nat)
    (visited : VisitedIncremental psi f a base steps) :
    fieldSpecializeHom hom x y (qincrement psi f a base steps) =
      (certifiedIncrement (hom a) (hom b) twoNonzero
        certifiedBase steps).raw := by
  induction steps with
  | zero => simpa [qincrement, certifiedIncrement] using baseMeaning
  | succ steps ih =>
      rcases visited with ⟨prior, added⟩
      rw [qincrement,
        fieldSpecializeHom_qaddHost_visited hom psi f a x y root
          curveEquation _ base added,
        ih prior, baseMeaning]
      rfl

end Cryptopals.SEAElkiesIncrementalBaseChange
