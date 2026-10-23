import SEAElkiesProposalProgram59
import SEAEtaCanonicalModel59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Weight covariance of the literal generic native proposal. Each
derivative chain is kept as a named scalar operation so normalization
does not expand the entire nested rational program at once. -/
namespace Cryptopals.SEAElkiesProposalScale59

open SEAElkiesProposalProgram59

variable {F A : Type*} [Field F] [CommRing A]

def etaDifference (four six s dg dj : F) : F := -12 * six * dj / (s * four * dg)
def etaDerivative (s diff g : F) : F := -s / 12 * diff * g
def invariantDerivative (four six delta : F) : F := -four * four * six / delta
def ratio (four six diff : F) : F := six / (four * diff)
def xDerivative (g gDot jDot dx dxx dxy : F) : F :=
  gDot * dx + g * (gDot * dxx + jDot * dxy)
def yDerivative (j gDot jDot dy dyy dxy : F) : F :=
  jDot * dy + j * (jDot * dyy + gDot * dxy)
def ratioDerivative (s dgDot djDot e0 dj : F) : F := (-s * dgDot / 12 - e0 * djDot) / dj
def fourth (four six diff e0 e0Dot level : F) : F :=
  (four - diff * (12 * e0Dot / e0 + 6 * four * four / six - 4 * six / four) + diff * diff) /
    (level * level)
def dualDerivative (fDot fx fy level : F) : F := -fDot * fx / (level * fy)
def sixth (four jDot j : F) : F := -four * jDot / j

def weightsProposal (part : F → F → ℕ → ℕ → F) (ell s : ℕ)
    (four six delta j g : F) : Proposal F :=
  let dg := g * part g j 1 0
  let dj := j * part g j 0 1
  let deltaL := delta * g ^ (12/s) / (ell : F) ^ 12
  let diff := etaDifference four six s dg dj
  let gDot := etaDerivative (s : F) diff g
  let jDot := invariantDerivative four six delta
  let e0 := ratio four six diff
  let dgDot := xDerivative g gDot jDot (part g j 1 0) (part g j 2 0) (part g j 1 1)
  let djDot := yDerivative j gDot jDot (part g j 0 1) (part g j 0 2) (part g j 1 1)
  let e0Dot := ratioDerivative (s : F) dgDot djDot e0 dj
  let fourL := fourth four six diff e0 e0Dot ell
  let jL := fourL ^ 3 / deltaL
  let f := (ell : F) ^ s / g
  let fDot := (s : F) * diff * f / 12
  let jLDot := dualDerivative fDot (part f jL 1 0) (part f jL 0 1) ell
  let sixL := sixth fourL jLDot jL
  ⟨-3 * (ell : F) ^ 4 * fourL, -2 * (ell : F) ^ 6 * sixL, -(ell : F) * diff / 2⟩

theorem literal_proposal_weights (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (a b g : F) :
    genericProposal (fieldArithmetic coefficients P) ell s a b g =
      weightsProposal (fieldArithmetic coefficients P).modularPartial ell s
        (-a/3) (-b/2) (((-a/3)^3-(-b/2)^2)/1728)
        ((-a/3)^3/(((-a/3)^3-(-b/2)^2)/1728)) g := by
  rfl

theorem eta_difference_scale (q four six s dg dj : F) (qNonzero : q ≠ 0) :
    etaDifference (q^2*four) (q^3*six) s dg dj = q * etaDifference four six s dg dj := by
  unfold etaDifference
  rw [show s * (q^2*four) * dg = q^2*(s*four*dg) by ring,
    show -12*(q^3*six)*dj = q^2*(q*(-12*six*dj)) by ring,
    mul_div_mul_left _ _ (pow_ne_zero 2 qNonzero)]
  ring

theorem eta_derivative_scale (q s diff g : F) :
    etaDerivative s (q*diff) g = q * etaDerivative s diff g := by
  unfold etaDerivative
  ring

theorem invariant_derivative_scale (q four six delta : F) (qNonzero : q ≠ 0) :
    invariantDerivative (q^2*four) (q^3*six) (q^6*delta) =
      q * invariantDerivative four six delta := by
  unfold invariantDerivative
  rw [show -(q^2*four)*(q^2*four)*(q^3*six) = q^6*(q*(-four*four*six)) by ring,
    mul_div_mul_left _ _ (pow_ne_zero 6 qNonzero)]
  ring

theorem ratio_scale (q four six diff : F) (qNonzero : q ≠ 0) :
    ratio (q^2*four) (q^3*six) (q*diff) = ratio four six diff := by
  unfold ratio
  rw [show (q^2*four)*(q*diff) = q^3*(four*diff) by ring,
    mul_div_mul_left _ _ (pow_ne_zero 3 qNonzero)]

theorem x_derivative_scale (q g gDot jDot dx dxx dxy : F) :
    xDerivative g (q*gDot) (q*jDot) dx dxx dxy = q * xDerivative g gDot jDot dx dxx dxy := by
  unfold xDerivative
  ring

theorem y_derivative_scale (q j gDot jDot dy dyy dxy : F) :
    yDerivative j (q*gDot) (q*jDot) dy dyy dxy = q * yDerivative j gDot jDot dy dyy dxy := by
  unfold yDerivative
  ring

theorem ratio_derivative_scale (q s dgDot djDot e0 dj : F) :
    ratioDerivative s (q*dgDot) (q*djDot) e0 dj = q * ratioDerivative s dgDot djDot e0 dj := by
  unfold ratioDerivative
  ring

theorem fourth_scale (q four six diff e0 e0Dot level : F) (qNonzero : q ≠ 0) :
    fourth (q^2*four) (q^3*six) (q*diff) e0 (q*e0Dot) level =
      q^2 * fourth four six diff e0 e0Dot level := by
  unfold fourth
  have sixTerm : 6*(q^2*four)*(q^2*four)/(q^3*six) = q*(6*four*four/six) := by
    rw [show 6*(q^2*four)*(q^2*four) = q^3*(q*(6*four*four)) by ring,
      mul_div_mul_left _ _ (pow_ne_zero 3 qNonzero)]
    ring
  have fourTerm : 4*(q^3*six)/(q^2*four) = q*(4*six/four) := by
    rw [show 4*(q^3*six) = q^2*(q*(4*six)) by ring,
      mul_div_mul_left _ _ (pow_ne_zero 2 qNonzero)]
    ring
  rw [sixTerm, fourTerm]
  ring

theorem dual_derivative_scale (q fDot fx fy level : F) :
    dualDerivative (q*fDot) fx fy level = q * dualDerivative fDot fx fy level := by
  unfold dualDerivative
  ring

theorem sixth_scale (q four jDot j : F) :
    sixth (q^2*four) (q*jDot) j = q^3 * sixth four jDot j := by
  unfold sixth
  ring

def scaledProposal (q : F) (p : Proposal F) : Proposal F :=
  ⟨q^2*p.a, q^3*p.b, q*p.coordinateSum⟩

theorem weights_proposal_scale (part : F → F → ℕ → ℕ → F) (ell s : ℕ)
    (q four six delta j g : F) (qNonzero : q ≠ 0) :
    weightsProposal part ell s (q^2*four) (q^3*six) (q^6*delta) j g =
      scaledProposal q (weightsProposal part ell s four six delta j g) := by
  have jScale : ∀ target4 targetDelta : F,
      (q^2*target4)^3/(q^6*targetDelta) = target4^3/targetDelta := by
    intro target4 targetDelta
    rw [mul_pow, ← pow_mul, show 2*3=6 from rfl,
      mul_div_mul_left _ _ (pow_ne_zero 6 qNonzero)]
  have deltaScale : q^6*delta*g^(12/s)/(ell:F)^12 =
      q^6*(delta*g^(12/s)/(ell:F)^12) := by ring
  simp only [weightsProposal, eta_difference_scale _ _ _ _ _ _ qNonzero,
    eta_derivative_scale, invariant_derivative_scale _ _ _ _ qNonzero,
    ratio_scale _ _ _ _ qNonzero, x_derivative_scale, y_derivative_scale,
    ratio_derivative_scale, fourth_scale _ _ _ _ _ _ _ qNonzero, deltaScale, jScale]
  have fScale : ∀ f : F, (s:F)*(q*etaDifference four six s (g*part g j 1 0)
      (j*part g j 0 1))*f/12 =
      q*((s:F)*etaDifference four six s (g*part g j 1 0) (j*part g j 0 1)*f/12) := by
    intro f
    ring
  simp only [fScale, dual_derivative_scale, sixth_scale, scaledProposal]
  congr 1 <;> ring

theorem source_delta_scale (q a b : F) :
    (((-(q^2*a)/3)^3-(-(q^3*b)/2)^2)/1728) =
      q^6*(((-a/3)^3-(-b/2)^2)/1728) := by ring

theorem literal_proposal_scale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (q a b g : F) (qNonzero : q ≠ 0) :
    genericProposal (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g =
      scaledProposal q (genericProposal (fieldArithmetic coefficients P) ell s a b g) := by
  rw [literal_proposal_weights, literal_proposal_weights, source_delta_scale,
    show -(q^2*a)/3=q^2*(-a/3) by ring,
    show -(q^3*b)/2=q^3*(-b/2) by ring]
  have invariant : ∀ x y : F, (q^2*x)^3/(q^6*y) = x^3/y := by
    intro x y
    rw [mul_pow, ← pow_mul, show 2*3=6 from rfl,
      mul_div_mul_left _ _ (pow_ne_zero 6 qNonzero)]
  rw [invariant]
  exact weights_proposal_scale _ _ _ _ _ _ _ _ _ qNonzero

end Cryptopals.SEAElkiesProposalScale59
