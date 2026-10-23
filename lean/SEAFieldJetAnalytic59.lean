import SEAFieldJet59
import Mathlib.Analysis.Calculus.Deriv.Inv
import Mathlib.Analysis.Calculus.Deriv.Add
import Mathlib.Analysis.Calculus.Deriv.Mul
import Mathlib.Analysis.Complex.Basic

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Forward differentiation is the actual derivative of every guarded
rational expression. A scalar normalization includes the q derivative.
Direction linearity then gives the exact Serre correction once the Euler
homogeneity identity is established for the expression in question. -/
namespace Cryptopals.SEAFieldJetAnalytic59

open SEAEtaRationalExpression59 SEAFieldJet59

variable {R : Type*} [CommRing R]

theorem evaluate_derivative (family : Complex → R →+* Complex) (z kappa : Complex)
    (direction : R → Complex) (regular : ∀ r, DifferentiableAt Complex (fun w => family w r) z)
    (atoms : ∀ r, kappa*deriv (fun w => family w r) z=direction r)
    (e : Expression R) (sourceGood : Good (family z) e) :
    DifferentiableAt Complex (fun w => value (family w) e) z ∧
      kappa*deriv (fun w => value (family w) e) z=(evaluate (family z) direction e).tangent := by
  induction e with
  | atom r => exact ⟨regular r,atoms r⟩
  | add a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_add _ a b).mp sourceGood
    obtain ⟨hA,dA⟩ := ha aGood
    obtain ⟨hB,dB⟩ := hb bGood
    refine ⟨hA.add hB,?_⟩
    change kappa*deriv (fun w => value (family w) a+value (family w) b) z=_
    rw [(hA.hasDerivAt.fun_add hB.hasDerivAt).deriv]
    change _=(evaluate (family z) direction a).tangent+(evaluate (family z) direction b).tangent
    rw [← dA,← dB]
    ring
  | mul a b ha hb =>
    obtain ⟨aGood,bGood⟩ := (good_mul _ a b).mp sourceGood
    obtain ⟨hA,dA⟩ := ha aGood
    obtain ⟨hB,dB⟩ := hb bGood
    refine ⟨hA.mul hB,?_⟩
    change kappa*deriv (fun w => value (family w) a*value (family w) b) z=_
    rw [(hA.hasDerivAt.fun_mul hB.hasDerivAt).deriv]
    simp only [evaluate,mul,evaluate_value]
    rw [← dA,← dB]
    ring
  | neg a ha =>
    obtain ⟨hA,dA⟩ := ha ((good_neg _ a).mp sourceGood)
    refine ⟨hA.neg,?_⟩
    change kappa*deriv (-(fun w => value (family w) a)) z=_
    rw [hA.hasDerivAt.neg.deriv]
    change _ = -(evaluate (family z) direction a).tangent
    rw [← dA]
    ring
  | inv a ha =>
    obtain ⟨aGood,nonzero⟩ := (inverse_guard_iff _ a).mp sourceGood
    obtain ⟨hA,dA⟩ := ha aGood
    have inverse := hA.hasDerivAt.inv nonzero
    refine ⟨inverse.differentiableAt,?_⟩
    change kappa*deriv ((fun w => value (family w) a)⁻¹) z=_
    rw [inverse.deriv]
    simp only [evaluate,inv,evaluate_value]
    rw [← dA]
    ring

theorem tangent_expression_derivative (family : Complex → R →+* Complex) (z kappa : Complex)
    (direction : R → Expression R)
    (regular : ∀ r, DifferentiableAt Complex (fun w => family w r) z)
    (atoms : ∀ r, kappa*deriv (fun w => family w r) z=value (family z) (direction r))
    (directionsGood : ∀ r, Good (family z) (direction r))
    (e : Expression R) (sourceGood : Good (family z) e) :
    Good (family z) (tangentExpression direction e) ∧
      kappa*deriv (fun w => value (family w) e) z=value (family z) (tangentExpression direction e) := by
  refine ⟨tangent_expression_good _ direction directionsGood e sourceGood,?_⟩
  rw [tangent_expression_value]
  exact (evaluate_derivative family z kappa _ regular atoms e sourceGood).2

theorem corrected_derivative (family : Complex → R →+* Complex) (z kappa c weight : Complex)
    (actual star euler : R → Complex)
    (regular : ∀ r, DifferentiableAt Complex (fun w => family w r) z)
    (atoms : ∀ r, kappa*deriv (fun w => family w r) z=actual r)
    (decomposition : ∀ r, actual r=star r+c*euler r)
    (e : Expression R) (sourceGood : Good (family z) e)
    (homogeneous : (evaluate (family z) euler e).tangent=weight*value (family z) e) :
    kappa*deriv (fun w => value (family w) e) z-c*weight*value (family z) e=
      (evaluate (family z) star e).tangent := by
  rw [(evaluate_derivative family z kappa actual regular atoms e sourceGood).2,
    evaluate_tangent_linear (family z) star euler actual 1 c (by simpa only [one_mul] using decomposition),
    homogeneous]
  ring

end Cryptopals.SEAFieldJetAnalytic59
