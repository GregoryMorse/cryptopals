import PaddingUnitPermutation48
import PaddingUnitDensity48

set_option autoImplicit false

namespace Cryptopals.PaddingBlindingDensity48
open Cryptopals.PaddingUnitPermutation48
open Cryptopals.PaddingUnitDensity48

/-- A unit message has at least one successful canonical blinding factor per
    four prefix residues. The factor is counted without using the message to
    choose it. -/
theorem uniform_factor_hit_count_lower (message blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (inside : 3 * (4 * blocks) ≤ p * q)
    [DecidablePred (UnitPrefix (4 * blocks) (p * q))] :
    blocks ≤ Fintype.card {factor : Fin (p * q) //
      UnitPrefix (4 * blocks) (p * q)
        (multiplyResidue message (p * q) factor)} := by
  classical
  rw [unit_prefix_hit_count message (4 * blocks) (p * q) unitMessage]
  calc
    blocks ≤ Fintype.card {target : Fin (p * q) //
        2 * (4 * blocks) ≤ target.val ∧
        target.val < 3 * (4 * blocks) ∧
        Nat.Coprime target.val (p * q)} :=
      unit_prefix_card_lower blocks p q primeP primeQ distinct inside
    _ = Fintype.card {target : Fin (p * q) // UnitPrefix (4 * blocks) (p * q) target} :=
      Fintype.card_congr (Equiv.refl _)

/-- In the stated byte-width domain, at least one in 262144 uniformly drawn
    canonical factors lands in the unit prefix. This integer inequality is the
    exact finite-count form of that probability statement. -/
theorem uniform_factor_hit_ratio_262144 (message blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (inside : 3 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    [DecidablePred (UnitPrefix (4 * blocks) (p * q))] :
    p * q ≤ 262144 * Fintype.card {factor : Fin (p * q) //
      UnitPrefix (4 * blocks) (p * q)
        (multiplyResidue message (p * q) factor)} := by
  have hits := uniform_factor_hit_count_lower message blocks p q
    primeP primeQ distinct unitMessage inside
  omega

end Cryptopals.PaddingBlindingDensity48
