import SEAElkiesLeafTranscript
import SchoofSourceBinaryPower
import SchoofFrobeniusHalfPower

set_option autoImplicit false

/-! The two literal Elkies Frobenius schedules. Python powers the cubic
to `(p-1)/2` and multiplies by stored `y`; C# powers the quotient-pair
`y` directly. Both use binary squaring and specialize to the same point
over every compatible torsion root. -/
namespace Cryptopals.SEAElkiesFrobeniusOperand

open Polynomial SchoofTorsionRing SchoofPairProjective
open SEAElkiesKernelBaseChange SEAElkiesProjectiveBaseChange
open SEAElkiesLeafTranscript SEAElkiesLinearBaseChange
open SchoofSplitTermination

variable {F E : Type*} [Field F] [Field E]

noncomputable def polynomialMultiply (psi : F[X])
    (left right : F[X]) : F[X] := (left * right) %ₘ psi

noncomputable def polynomialPower (psi value : F[X]) (exponent : Nat) : F[X] :=
  SchoofSourceBinaryPower.loop (polynomialMultiply psi) exponent 1 value

noncomputable def pairPower (psi f : F[X])
    (value : Pair F[X]) (exponent : Nat) : Pair F[X] :=
  SchoofSourceBinaryPower.loop (quotientMul psi f) exponent one value

theorem polynomialMultiply_eval (hom : F →+* E) (psi : F[X])
    (x : E) (root : psi.eval₂ hom x = 0)
    (left right : F[X]) :
    (polynomialMultiply psi left right).eval₂ hom x =
      left.eval₂ hom x * right.eval₂ hom x := by
  rw [polynomialMultiply,
    SchoofComponentSplit.eval₂_remainder_at_root hom psi _ x root,
    Polynomial.eval₂_mul]

theorem polynomialPower_eval (hom : F →+* E) (psi value : F[X])
    (x : E) (root : psi.eval₂ hom x = 0) (exponent : Nat) :
    (polynomialPower psi value exponent).eval₂ hom x =
      (value.eval₂ hom x) ^ exponent := by
  rw [polynomialPower,
    SchoofSourceBinaryPower.loop_meaning (polynomialMultiply psi)
      (fun value => value.eval₂ hom x)
      (polynomialMultiply_eval hom psi x root)]
  simp

theorem pairPower_eval (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (value : Pair F[X]) (exponent : Nat) :
    evaluateAtHom hom x y (pairPower psi f value exponent) =
      (evaluateAtHom hom x y value) ^ exponent := by
  rw [pairPower,
    SchoofSourceBinaryPower.loop_meaning (quotientMul psi f)
      (fun value => evaluateAtHom hom x y value)
      (evaluate_quotientMul hom psi f x y root curveEquation)]
  simp [evaluateAtHom, one]

noncomputable def pythonFrobenius (psi f : F[X]) (p : Nat)
    (base : RawPoint (K := F)) : RawPoint (K := F) :=
  ⟨constant (polynomialPower psi X p),
    quotientMul psi f base.y
      (constant (polynomialPower psi f ((p - 1) / 2))), one⟩

noncomputable def csharpFrobenius (psi f : F[X]) (p : Nat)
    (base : RawPoint (K := F)) : RawPoint (K := F) :=
  ⟨pairPower psi f base.x p, pairPower psi f base.y p, one⟩

theorem pythonFrobenius_meaning (hom : F →+* E)
    (psi f : F[X]) (p : Nat) (odd : p % 2 = 1)
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (base : RawPoint (K := F))
    (baseY : evaluateAtHom hom x y base.y = y) :
    fieldSpecializeHom hom x y (pythonFrobenius psi f p base) =
      ⟨x ^ p, y ^ p, 1⟩ := by
  apply SchoofProjective.Point.ext
  · simp [fieldSpecializeHom, pythonFrobenius, evaluateAtHom,
      constant, polynomialPower_eval hom psi X x root]
  · simp only [fieldSpecializeHom, pythonFrobenius]
    rw [evaluate_quotientMul hom psi f x y root curveEquation,
      baseY]
    simp [evaluateAtHom, constant,
      polynomialPower_eval hom psi f x root]
    exact (SchoofFrobeniusHalfPower.frobenius_y_from_square
      y (f.eval₂ hom x) p odd curveEquation).symm
  · simp [fieldSpecializeHom, pythonFrobenius,
      evaluateAtHom, one]

theorem csharpFrobenius_meaning (hom : F →+* E)
    (psi f : F[X]) (p : Nat) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (base : RawPoint (K := F))
    (baseX : evaluateAtHom hom x y base.x = x)
    (baseY : evaluateAtHom hom x y base.y = y) :
    fieldSpecializeHom hom x y (csharpFrobenius psi f p base) =
      ⟨x ^ p, y ^ p, 1⟩ := by
  apply SchoofProjective.Point.ext
  · simp [fieldSpecializeHom, csharpFrobenius,
      pairPower_eval hom psi f x y root curveEquation, baseX]
  · simp [fieldSpecializeHom, csharpFrobenius,
      pairPower_eval hom psi f x y root curveEquation, baseY]
  · simp [fieldSpecializeHom, csharpFrobenius,
      evaluateAtHom, one]

theorem componentBase_meaning
    [DecidableEq F] (hom : F →+* E) (f : F[X])
    (component : RuntimeComponent F) (x y : E)
    (compatible : component.compatibleOver hom f x y) :
    fieldSpecializeHom hom x y (componentBase component) =
      ⟨x, y, 1⟩ := by
  cases selected : component.yRoot with
  | none =>
      simp [componentBase, selected, fieldSpecializeHom_qaffineBase]
  | some yRoot =>
      have signed : yRoot.eval₂ hom x = y := by
        have h := compatible.2.2
        simp only [selected] at h
        exact h
      have base := fieldSpecializeHom_qlinearBase hom x yRoot
      rw [signed] at base
      simpa [componentBase, selected] using base

theorem component_pythonFrobenius_meaning
    [DecidableEq F] (hom : F →+* E) (f : F[X])
    (component : RuntimeComponent F) (p : Nat)
    (odd : p % 2 = 1) (x y : E)
    (compatible : component.compatibleOver hom f x y) :
    fieldSpecializeHom hom x y
      (pythonFrobenius component.modulus f p (componentBase component)) =
        ⟨x ^ p, y ^ p, 1⟩ := by
  have base := componentBase_meaning hom f component x y compatible
  have baseY : evaluateAtHom hom x y (componentBase component).y = y := by
    simpa [fieldSpecializeHom] using
      congrArg (fun point : SchoofProjective.Point E => point.y) base
  exact pythonFrobenius_meaning hom component.modulus f p odd x y
    compatible.1 (by simpa [pow_two] using compatible.2.1)
      (componentBase component) baseY

theorem component_csharpFrobenius_meaning
    [DecidableEq F] (hom : F →+* E) (f : F[X])
    (component : RuntimeComponent F) (p : Nat) (x y : E)
    (compatible : component.compatibleOver hom f x y) :
    fieldSpecializeHom hom x y
      (csharpFrobenius component.modulus f p (componentBase component)) =
        ⟨x ^ p, y ^ p, 1⟩ := by
  have base := componentBase_meaning hom f component x y compatible
  have baseX : evaluateAtHom hom x y (componentBase component).x = x := by
    simpa [fieldSpecializeHom] using
      congrArg (fun point : SchoofProjective.Point E => point.x) base
  have baseY : evaluateAtHom hom x y (componentBase component).y = y := by
    simpa [fieldSpecializeHom] using
      congrArg (fun point : SchoofProjective.Point E => point.y) base
  exact csharpFrobenius_meaning hom component.modulus f p x y
    compatible.1 (by simpa [pow_two] using compatible.2.1)
      (componentBase component) baseX baseY

theorem component_frobenius_routes_agree
    [DecidableEq F] (hom : F →+* E) (f : F[X])
    (component : RuntimeComponent F) (p : Nat)
    (odd : p % 2 = 1) (x y : E)
    (compatible : component.compatibleOver hom f x y) :
    fieldSpecializeHom hom x y
        (pythonFrobenius component.modulus f p (componentBase component)) =
      fieldSpecializeHom hom x y
        (csharpFrobenius component.modulus f p (componentBase component)) := by
  rw [component_pythonFrobenius_meaning hom f component p odd x y compatible,
    component_csharpFrobenius_meaning hom f component p x y compatible]

theorem component_pythonFrobenius_receipt
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    (component : RuntimeComponent (ZMod p))
    (odd : p % 2 = 1) (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y) :
    fieldSpecializeHom (algebraMap (ZMod p) K) x y
        (pythonFrobenius component.modulus
          (cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component)) =
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve).raw ∧
    SchoofProjectiveScale.decoded
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve) =
        SchoofFrobeniusPoint.shortCurveFrobenius a b p
          (SchoofProjectiveScale.decoded
            (SchoofProjectiveScale.affineCertified
              (a : K) (b : K) x y onCurve)) := by
  constructor
  · rw [component_pythonFrobenius_meaning
      (algebraMap (ZMod p) K) (cubic (a : ZMod p) (b : ZMod p))
      component p odd x y compatible]
    rfl
  · exact SchoofProjectiveScale.decoded_frobeniusCertified
      a b p x y onCurve

theorem component_csharpFrobenius_receipt
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    (component : RuntimeComponent (ZMod p))
    (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y) :
    fieldSpecializeHom (algebraMap (ZMod p) K) x y
        (csharpFrobenius component.modulus
          (cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component)) =
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve).raw ∧
    SchoofProjectiveScale.decoded
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve) =
        SchoofFrobeniusPoint.shortCurveFrobenius a b p
          (SchoofProjectiveScale.decoded
            (SchoofProjectiveScale.affineCertified
              (a : K) (b : K) x y onCurve)) := by
  constructor
  · rw [component_csharpFrobenius_meaning
      (algebraMap (ZMod p) K) (cubic (a : ZMod p) (b : ZMod p))
      component p x y compatible]
    rfl
  · exact SchoofProjectiveScale.decoded_frobeniusCertified
      a b p x y onCurve

noncomputable def hostFrobenius (python : Bool)
    (psi f : F[X]) (p : Nat) (base : RawPoint (K := F)) :
    RawPoint (K := F) :=
  if python then pythonFrobenius psi f p base
    else csharpFrobenius psi f p base

theorem component_hostFrobenius_receipt
    (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    (component : RuntimeComponent (ZMod p))
    (odd : p % 2 = 1) (x y : K)
    (compatible : component.compatibleOver
      (algebraMap (ZMod p) K)
      (cubic (a : ZMod p) (b : ZMod p)) x y)
    (onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (python : Bool) :
    fieldSpecializeHom (algebraMap (ZMod p) K) x y
        (hostFrobenius python component.modulus
          (cubic (a : ZMod p) (b : ZMod p)) p
          (componentBase component)) =
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve).raw ∧
    SchoofProjectiveScale.decoded
      (SchoofProjectiveScale.frobeniusCertified a b p x y onCurve) =
        SchoofFrobeniusPoint.shortCurveFrobenius a b p
          (SchoofProjectiveScale.decoded
            (SchoofProjectiveScale.affineCertified
              (a : K) (b : K) x y onCurve)) := by
  cases python with
  | false =>
      exact component_csharpFrobenius_receipt p a b component
        x y compatible onCurve
  | true =>
      exact component_pythonFrobenius_receipt p a b component
        odd x y compatible onCurve

end Cryptopals.SEAElkiesFrobeniusOperand
