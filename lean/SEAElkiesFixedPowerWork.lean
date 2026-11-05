import SEAElkiesFixedInput

set_option autoImplicit false
set_option Elab.async false

/-! Complete source binary powering of X to the field characteristic,
modulo the actually supplied monic eta fiber. Each multiply includes the
real normalized convolution, long division and manual inverse. The final
discarded square is retained. The budget uses only p and ell. -/
namespace Cryptopals.SEAElkiesFixedPowerWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SEAElkiesFixedInput

structure Report where
  value : List Int
  work : Nat
  rounds : Nat
  calls : Nat

theorem one_nonzero (p : Nat) [Fact (Nat.Prime p)] : ((1 : Int) : ZMod p)≠0 := by
  simp only [Int.cast_one]
  exact one_ne_zero

noncomputable def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) : Report :=
  let raised := SchoofReferencePowerWork.power csharp p (initial p ell input) 1
    (one_nonzero p) p [0,1]
  ⟨raised.value,SchoofReferencePowerWork.cost csharp p (initial p ell input) 1
    (one_nonzero p) p [0,1]+6,raised.rounds,raised.calls⟩

def budget (p ell : Nat) : Nat := SchoofReferencePowerWork.budget p.size (ell+1) (ell+2) p.size+6

theorem field_bits_positive (p : Nat) [Fact (Nat.Prime p)] : 1 ≤ p.size := by
  have positive := Nat.size_le_size (Fact.out : Nat.Prime p).one_le
  simpa only [show Nat.size 1=1 by decide] using positive

theorem seed_bounded (p ell : Nat) [Fact (Nat.Prime p)] : SchoofSignedProductWork.Bounded p.size (ell+2) [0,1] := by
  refine ⟨by simp only [List.length_cons,List.length_nil]; omega,?_⟩
  intro value member
  simp only [List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl
  · simp
  · exact field_bits_positive p

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).work ≤ budget p ell := by
  have priced := SchoofReferencePowerWork.cost_bound csharp p p.size (ell+2) p.size (Nat.lt_size_self p)
    (initial p ell input) (by rw [initial_length]; omega) (by omega) 1 (one_nonzero p)
    (modulus_canonical p ell input) p (Nat.le_refl _) [0,1] (seed_bounded p ell)
  rw [initial_length] at priced
  change SchoofReferencePowerWork.cost csharp p (initial p ell input) 1 (one_nonzero p) p [0,1]+6 ≤ _
  unfold budget
  omega

theorem rounds_exact (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).rounds=p.size := SchoofReferencePowerWork.rounds_exact _ _ _ _ _ _ _

theorem calls_exact (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).calls=p.size+SchoofBinaryPowerWork.ones p :=
  SchoofReferencePowerWork.calls_exact _ _ _ _ _ _ _

theorem output_normalized (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    normalizeFieldArray p (compute csharp p ell input).value=(compute csharp p ell input).value :=
  SchoofReferencePowerWork.value_normalized _ _ _ _ _ _ _

theorem output_length (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute csharp p ell input).value.length ≤ ell+1 := by
  have bound := SchoofReferencePowerWork.value_length csharp p (initial p ell input) 1 (one_nonzero p)
    p [0,1] (Or.inl (Fact.out : Nat.Prime p).pos)
  rw [initial_length] at bound
  exact bound

theorem output_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    Canonical p (compute csharp p ell input).value :=
  SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (output_normalized csharp p ell input)

theorem output_bits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    SEASeriesReductionWork.Bounded (compute csharp p ell input).value p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size (output_canonical csharp p ell input value member) (Nat.le_refl _)

theorem seed_polynomial (p : Nat) [Fact (Nat.Prime p)] : denote p [0,1]=(X : (ZMod p)[X]) := by
  unfold denote
  simp only [castCoefficients,Int.cast_zero,Int.cast_one,fromCoefficients_cons,fromCoefficients_empty,
    Polynomial.C_0,Polynomial.C_1,mul_zero,add_zero,_root_.mul_one,zero_add]

theorem polynomial_value (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    denote p (compute csharp p ell input).value=X^p%polynomial p ell input := by
  change denote p (SchoofReferencePowerWork.power csharp p (initial p ell input) 1
    (one_nonzero p) p [0,1]).value=_
  rw [SchoofReferencePowerWork.canonical_remainder csharp p (initial p ell input) 1
    (one_nonzero p) p [0,1] (Or.inl (Fact.out : Nat.Prime p).pos),source_modulus,seed_polynomial]

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (compute false p ell input).value=(compute true p ell input).value :=
  SchoofReferencePowerWork.policies_agree _ _ _ _ _ _

end Cryptopals.SEAElkiesFixedPowerWork
