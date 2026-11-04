import SEAElkiesFreshImageRuntime
import SEAElkiesEagerTreeWork
import SEAKernelGcdMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The checked wrapper constructs its unsigned component exactly once.
The raw monic check does not require canonical interior coefficients.
Its executed gcd screens derive the geometric retry domain after manual
modulus normalization; neither a successful scan nor torsion membership
is assumed here. -/
namespace Cryptopals.SEAElkiesInitialDomain

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedStartContracts
open SEAElkiesOriginalImageInputs SEAElkiesEagerTreeWork

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)

theorem leading_nonzero : ((1 : Int) : ZMod p) ≠ 0 := by simp

noncomputable def context (positive : 0 < low.length) :
    Context p (height p a b low 1 none) (width low none) :=
  SEAElkiesFreshImageRuntime.context csharp p a b low 1 (leading_nonzero p) positive none

theorem normalized_polynomial (positive : 0 < low.length) :
    denote p ((context csharp p a b low positive).initial++[1])=SEAKernelGcdMeaning.parent p low := by
  have scaled := normalized_polynomial_is_scaled p (low++[1])
    (SchoofReferenceProductWork.inverse p 1 (leading_nonzero p))
  rw [SchoofModulusConstructionWork.scaled_monic_encoding p low 1 _
    (SchoofReferenceProductWork.inverse_law p 1 (leading_nonzero p))] at scaled
  have inverse : (SchoofReferenceProductWork.inverse p 1 (leading_nonzero p) : ZMod p)=1 := by
    simpa only [Int.cast_one,_root_.one_mul] using SchoofReferenceProductWork.inverse_law p 1 (leading_nonzero p)
  rw [inverse,Polynomial.C_1,_root_.mul_one] at scaled
  exact scaled

theorem degree_preserved (positive : 0 < low.length) :
    (context csharp p a b low positive).initial.length=low.length :=
  SchoofModulusConstructionWork.low_length p low 1 (leading_nonzero p)

theorem cubic_polynomial (positive : 0 < low.length) :
    denote p (context csharp p a b low positive).cubic=SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p) := by
  simp only [context,SEAElkiesFreshImageRuntime.context,SEAElkiesOriginalImageInputs.cubic,
    denote,castCoefficients,fromCoefficients_cons,fromCoefficients_empty,
    Int.cast_zero,Int.cast_one,Polynomial.C_0,Polynomial.C_1,SchoofTorsionRing.cubic]
  ring

noncomputable def inputs (ell : Nat) (level : 3 ≤ ell) (positive : 0 < low.length) :
    SEAElkiesRetainedRetryStep.Inputs (context csharp p a b low positive) where
  wide := by have := width_at_least_four low none; omega
  ell := ell
  level := level
  a := a
  aBound := ⟨by have := width_at_least_four low none; simp only [List.length_singleton]; omega,
    by intro value member; rw [List.mem_singleton] at member; subst value; exact (parameter_bits p a b low 1 none).1⟩
  kernelLow := low
  kernelLead := 1

noncomputable def child (positive : 0 < low.length) :
    SchoofWholeNormSplitWork.Child p (height p a b low 1 none) (width low none) :=
  ⟨context csharp p a b low positive,initializeValues (context csharp p a b low positive) a none⟩

theorem unsigned (positive : 0 < low.length) : (child csharp p a b low positive).prepared.root=none := by
  cases csharp <;> rfl

theorem accepted (positive : 0 < low.length) : (child csharp p a b low positive).prepared.accepted=true := by
  cases csharp <;> rfl

theorem generated (positive : 0 < low.length) :
    Generated (context csharp p a b low positive) (child csharp p a b low positive).prepared :=
  initialization_contracts _ (by have := width_at_least_four low none; omega)
    a (parameter_bits p a b low 1 none).1 none (by intro raw impossible; cases impossible)

theorem room (positive : 0 < low.length) :
    (context csharp p a b low positive).initial.length+1 ≤ width low none := by
  rw [degree_preserved]
  unfold width
  omega

theorem good (positive : 0 < low.length) (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) :
    SchoofRetryNodeDomain.Good (child csharp p a b low positive) := by
  have geometry := (SEAKernelGcdMeaning.accepted_iff_squarefree csharp p a b low).mp screens
  refine ⟨⟨generated csharp p a b low positive,accepted csharp p a b low positive,room csharp p a b low positive⟩,
    ?_,?_,?_,?_⟩
  · change Squarefree (denote p ((context csharp p a b low positive).initial++[1]))
    rw [normalized_polynomial]
    exact geometry.1
  · intro zero
    have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
    have smaller := Nat.le_of_dvd (by decide : 0 < 2) divides
    omega
  · change IsCoprime (denote p ((context csharp p a b low positive).initial++[1]))
      (denote p (context csharp p a b low positive).cubic)
    rw [normalized_polynomial,cubic_polynomial]
    exact geometry.2
  · intro raw stored
    rw [unsigned] at stored
    cases stored

noncomputable def node (positive : 0 < low.length) (field : 3 < p)
    (screens : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) :
    Node p (height p a b low 1 none) (width low none) :=
  ⟨child csharp p a b low positive,good csharp p a b low positive field screens⟩

theorem initialization_paid (positive : 0 < low.length) :
    (child csharp p a b low positive).prepared.cost+
      SchoofWholeNormSplitWork.childPotential (child csharp p a b low positive) ≤
        initialBudget (context csharp p a b low positive) :=
  initialization_work _ (by have := width_at_least_four low none; omega)
    a (parameter_bits p a b low 1 none).1 none (by intro raw impossible; cases impossible)

end Cryptopals.SEAElkiesInitialDomain
