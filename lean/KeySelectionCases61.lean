import KeySelectionZeroChoice61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KeySelectionCases61

open KeySelectionGeometry61 KeySelectionChoice61 KeySelectionZeroChoice61

def verificationPoint
    (q : Nat) [Fact q.Prime] {H : Type} [AddCommGroup H]
    (u : ZMod q) (point : H) : H :=
  if u = 0 then -point else point

/-- The finite selector covers both coefficient cases. At coefficient zero,
    the verified point is negated; this is essential to change the public
    element. The theorem states the algebraic preconditions explicitly. -/
theorem choose_complete_both_cases
    (q : Nat) [Fact q.Prime] (large : 4 < q)
    {H : Type} [AddCommGroup H] [Module (ZMod q) H] [DecidableEq H]
    (u v : ZMod q) (point originalBase originalPublic : H)
    (vNonzero : v ≠ 0) (pointNonzero : point ≠ 0)
    (originalEquation : point = u • originalBase + v • originalPublic)
    (differentPublic : -originalPublic ≠ originalPublic) :
    ∃ index,
      choose q u v (verificationPoint q u point)
        originalBase originalPublic = some index ∧
      index < 4 ∧
      Good u v (verificationPoint q u point)
        originalBase originalPublic ((index + 1 : Nat) : ZMod q) ∧
      u • selectedBase u v (verificationPoint q u point)
          ((index + 1 : Nat) : ZMod q) +
        v • selectedPublic u v (verificationPoint q u point)
          ((index + 1 : Nat) : ZMod q) =
        verificationPoint q u point := by
  by_cases zero : u = 0
  · subst u
    have same : point = v • originalPublic := by
      simpa using originalEquation
    have opposite : -point = -(v • originalPublic) := congrArg Neg.neg same
    have nonzeroNeg : -point ≠ 0 := by simpa using pointNonzero
    obtain ⟨index, found, bound, good⟩ :=
      choose_complete_zero q large v (-point) originalBase originalPublic
        vNonzero nonzeroNeg opposite differentPublic
    have verified := verification_recovers (0 : ZMod q) v
      ((index + 1 : Nat) : ZMod q) (-point) good.2.1
    exact ⟨index, by simpa [verificationPoint] using found, bound,
      by simpa [verificationPoint] using good,
      by simpa [verificationPoint] using verified⟩
  · obtain ⟨index, found, bound, good⟩ :=
      choose_complete q large u v point originalBase originalPublic
        zero vNonzero pointNonzero
    have verified := verification_recovers u v
      ((index + 1 : Nat) : ZMod q) point good.2.1
    exact ⟨index, by simpa [verificationPoint, zero] using found, bound,
      by simpa [verificationPoint, zero] using good,
      by simpa [verificationPoint, zero] using verified⟩

end Cryptopals.KeySelectionCases61
