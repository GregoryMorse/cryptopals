import SEAFieldScalarWork
import SchoofModulusConstructionWork

set_option autoImplicit false
set_option Elab.async false

/-! The validation cubic is constructed directly as [b mod p,a mod p,0,1].
Both reductions are executed before either gcd screen. This is the
short-curve cubic, with canonical coefficients and fixed original width. -/
namespace Cryptopals.SEAKernelCubicWork

open SEAFieldScalarWork SchoofIntBridge SchoofCanonicalCoefficients SchoofTorsionRing

structure Report where
  values : List Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (a b : Int) : Report :=
  ⟨[normalize csharp p b,normalize csharp p a,0,1],
    normalizeCost csharp p b+normalizeCost csharp p a+6⟩

def budget (p parameterBits : Nat) : Nat := 2*normalizeBudget p parameterBits+6

theorem result_length (csharp : Bool) (p : Nat) (a b : Int) : (compute csharp p a b).values.length=4 := rfl

theorem low_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a b : Int) :
    Canonical p [normalize csharp p b,normalize csharp p a,0] := by
  intro value member
  simp only [List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl
  · exact normalize_canonical csharp p positive b
  · exact normalize_canonical csharp p positive a
  · exact ⟨by omega,by exact_mod_cast positive⟩

theorem result_canonical (csharp : Bool) (p : Nat) (oneLt : 1<p) (a b : Int) :
    normalizeFieldArray p (compute csharp p a b).values=(compute csharp p a b).values := by
  exact SchoofModulusConstructionWork.monic_array_normalized p oneLt
    [normalize csharp p b,normalize csharp p a,0] (low_canonical csharp p (by omega) a b)

theorem result_bits (csharp : Bool) (p : Nat) (oneLt : 1<p) (a b : Int) :
    SEASeriesReductionWork.Bounded (compute csharp p a b).values p.size := by
  intro value member
  have cell := SchoofPolynomialArrayBounds.canonical_cells p (by omega) _ (result_canonical csharp p oneLt a b) value member
  exact SchoofCrtStepWork.canonical_bits value p p.size cell (Nat.le_refl _)

theorem complete_cost (csharp : Bool) (p parameterBits : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (compute csharp p a b).work ≤ budget p parameterBits := by
  have first := normalize_complete_cost csharp p parameterBits positive b hb
  have second := normalize_complete_cost csharp p parameterBits positive a ha
  change normalizeCost csharp p b+normalizeCost csharp p a+6 ≤ _
  unfold budget
  omega

theorem result_field (csharp : Bool) (p : Nat) (positive : 0<p) (a b : Int) :
    fromCoefficients (castCoefficients p (compute csharp p a b).values)=cubic (a : ZMod p) (b : ZMod p) := by
  change fromCoefficients (castCoefficients p [normalize csharp p b,normalize csharp p a,0,1])=_
  rw [shortCubic_coefficients,normalize_field csharp p positive a,normalize_field csharp p positive b]

theorem host_agreement (p : Nat) (positive : 0<p) (a b : Int) :
    (compute false p a b).values=(compute true p a b).values := by
  simp only [compute,normalization_host_agreement p positive]

end Cryptopals.SEAKernelCubicWork
