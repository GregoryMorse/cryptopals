import SEAEtaModularDerivatives59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Normalize E4 and E6 to the same canonical value t=j/(j-1728).
The scaled derivative sends j to -j; its Ramanujan E2 value is the rational
function 3t-2. This permits signed E6 recovery by differentiating the regular
fourth target in the two canonical source variables, with no inverse dj. -/
namespace Cryptopals.SEAEtaCanonicalConnection59

open Complex UpperHalfPlane SEAEtaLogDerivative59 SEAEtaModularDerivatives59

noncomputable def scale (z : Complex) : Complex := e4 z/e6 z
noncomputable def canonicalFour (z : Complex) : Complex := e4 z^3/e6 z^2

theorem scale_nonzero (z : Complex) (fourNZ : e4 z≠0) (sixNZ : e6 z≠0) : scale z≠0 :=
  div_ne_zero fourNZ sixNZ

theorem canonical_four_scaled (z : Complex) (sixNZ : e6 z≠0) :
    scale z^2*e4 z=canonicalFour z := by
  unfold scale canonicalFour
  field_simp [sixNZ]

theorem canonical_six_scaled (z : Complex) (sixNZ : e6 z≠0) :
    scale z^3*e6 z=canonicalFour z := by
  unfold scale canonicalFour
  field_simp [sixNZ]

theorem canonical_four_j (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    canonicalFour z=jFunction z/(jFunction z-1728) := by
  have deltaNZ := delta_nonzero z upper
  have jDifference : jFunction z-1728=e6 z^2/delta z := by
    unfold jFunction
    field_simp [deltaNZ]
    unfold delta
    ring
  rw [jDifference]
  unfold canonicalFour jFunction
  field_simp [sixNZ,deltaNZ]

theorem scale_regular (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    DifferentiableAt Complex scale z := (e4_regular z upper).div (e6_regular z upper) sixNZ

theorem scale_q_derivative (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    qDeriv scale z=
      (((e2 z*e4 z-e6 z)/3)*e6 z-e4 z*((e2 z*e6 z-e4 z^2)/2))/e6 z^2 := by
  unfold qDeriv scale
  rw [((e4_regular z upper).hasDerivAt.fun_div (e6_regular z upper).hasDerivAt sixNZ).deriv]
  have h4 := ramanujan_e4 z upper
  have h6 := ramanujan_e6 z upper
  unfold qDeriv at h4 h6
  linear_combination (norm := ring_nf) (e6 z/e6 z^2)*h4-(e4 z/e6 z^2)*h6

theorem canonical_connection (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    scale z*e2 z+6*qDeriv scale z=3*canonicalFour z-2 := by
  rw [scale_q_derivative z upper sixNZ]
  unfold scale canonicalFour
  field_simp [sixNZ]
  ring

theorem canonical_j_derivative (z : Complex) (upper : z∈upperHalfPlaneSet) (sixNZ : e6 z≠0) :
    scale z*qDeriv jFunction z = -jFunction z := by
  rw [j_q_derivative z upper]
  unfold scale jFunction
  field_simp [sixNZ,delta_nonzero z upper]

end Cryptopals.SEAEtaCanonicalConnection59
