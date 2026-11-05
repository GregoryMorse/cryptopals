import SEAFieldScalarWork
import AffineMembershipWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only canonical group coefficients. Raw coefficients remain the
inputs to the discriminant/root/observation algorithms; only the affine
group instance is normalized. Both hosts pay these two normalizations. -/
namespace Cryptopals.SEAGroupEntryWork

open SEAFieldScalarWork

structure Report where
  a : Int
  b : Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (a b : Int) : Report :=
  ⟨normalize csharp p a, normalize csharp p b,
    normalizeCost csharp p a + normalizeCost csharp p b + 4⟩

def budget (p : Nat) (a b : Int) : Nat := normalizeBudget p a.natAbs.size + normalizeBudget p b.natAbs.size + 4

theorem complete_cost (csharp : Bool) (p : Nat) (a b : Int) (positive : 0 < p) :
    (compute csharp p a b).work ≤ budget p a b := by
  have left := normalize_complete_cost csharp p a.natAbs.size positive a (Nat.le_refl _)
  have right := normalize_complete_cost csharp p b.natAbs.size positive b (Nat.le_refl _)
  dsimp only [compute, budget]
  omega

theorem canonical (csharp : Bool) (p : Nat) (a b : Int) (positive : 0 < p) :
    (0 ≤ (compute csharp p a b).a ∧ (compute csharp p a b).a < p) ∧
      (0 ≤ (compute csharp p a b).b ∧ (compute csharp p a b).b < p) :=
  ⟨normalize_canonical csharp p positive a, normalize_canonical csharp p positive b⟩

theorem field_values (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    ((compute csharp p a b).a : ZMod p) = (a : ZMod p) ∧
      ((compute csharp p a b).b : ZMod p) = (b : ZMod p) := by
  simp only [compute, normalize_exact csharp p (Fact.out : Nat.Prime p).pos, ZMod.intCast_mod]
  constructor <;> trivial

theorem same_curve (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    AffinePointArithmetic.curve ((compute csharp p a b).a : ZMod p) ((compute csharp p a b).b : ZMod p) =
      AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p) := by
  rw [(field_values csharp p a b).1, (field_values csharp p a b).2]

theorem coefficient_domain (csharp : Bool) (p : Nat) (a b : Int) (positive : 0 < p) :
    |(compute csharp p a b).a| ≤ p ∧ |(compute csharp p a b).b| ≤ p := by
  obtain ⟨left, right⟩ := canonical csharp p a b positive
  rw [abs_of_nonneg left.1, abs_of_nonneg right.1]
  exact ⟨left.2.le, right.2.le⟩

theorem host_agreement (p : Nat) (a b : Int) (positive : 0 < p) :
    (compute false p a b).a = (compute true p a b).a ∧
      (compute false p a b).b = (compute true p a b).b := by
  simp only [compute, normalize_exact false p positive, normalize_exact true p positive]
  constructor <;> trivial

end Cryptopals.SEAGroupEntryWork
