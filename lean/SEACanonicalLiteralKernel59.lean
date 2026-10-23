import SEAEtaLiteralProposal59
import SEAComplexCanonicalRecovery59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Compose the literal generic proposal, canonical curve transport and
complete ODE reconstruction. The source branch's inverse guards remain
explicit; neither successful recovery nor a target curve is a premise. -/
namespace Cryptopals.SEACanonicalLiteralKernel59

open Complex UpperHalfPlane MvPolynomial
open SEAElkiesProposalProgram59 SEAElkiesProposalScale59 SEAEtaLiteralProposal59
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaActualSixthTarget59 SEAEtaReciprocalRoot59
open SEAEtaCanonicalModel59 SEAEtaCurveTarget59 SEAComplexWeierstrassCurve
open SEAComplexCanonicalRecovery59 SEAFieldHostKernel59
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

noncomputable def nativeKernel {A F : Type*} [CommRing A] [Field F]
    (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (a b g : F) : Polynomial F :=
  let proposed := genericProposal (fieldArithmetic coefficients P) ell s a b g
  hostKernel ((ell-1)/2) ell a b proposed.a proposed.b proposed.coordinateSum

section Actual

variable (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell)
    (index : Option (Fin ell)) (z : UpperHalfPlane)
    (fourNZ : e4 z ≠ 0) (sixNZ : e6 z ≠ 0)
    (dgNZ : weightedX (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (djNZ : weightedY (SEAEtaGeneratedRelation59.relation zeta ell terms)
      (complexConjugate ell index) jFunction z ≠ 0)
    (targetFourNZ : targetE4 ell index z ≠ 0)
    (dualGuard : value (pderiv 1 (SEAEtaGeneratedRelation59.relation zeta ell terms))
      (reciprocal ell index z) (targetJ ell index z) ≠ 0)

include primitive fourNZ sixNZ dgNZ djNZ targetFourNZ dualGuard

theorem canonical_literal_proposal_actual :
    genericProposal (fieldArithmetic (RingHom.id ℂ)
        (SEAEtaGeneratedRelation59.relation zeta ell terms))
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) =
      scaledProposal (coordinateScale (sourceA z) (sourceB z))
        (⟨(quotientCurve z ell index).a₄, (quotientCurve z ell index).a₆,
          -(ell : ℂ) * periodScale * difference ell index z / 2⟩ : Proposal ℂ) := by
  have qNZ := coordinate_scale_nonzero (sourceA z) (sourceB z)
    (source_a_nonzero z fourNZ) (source_b_nonzero z sixNZ)
  rw [← source_j z,
    canonical_a_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ),
    canonical_b_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ),
    literal_proposal_scale _ _ _ _ _ _ _ _ qNZ]
  exact congrArg (scaledProposal (coordinateScale (sourceA z) (sourceB z)))
    (literal_proposal_actual zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ targetFourNZ dualGuard)

theorem canonical_native_kernel_eq_indexed :
    nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) = canonicalIndexedKernel z ell index := by
  unfold nativeKernel
  rw [canonical_literal_proposal_actual zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
    targetFourNZ dualGuard]
  rfl

variable (large : 2 < ell)

include large

theorem canonical_native_kernel_is_cyclic :
    ∃ P : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point,
      addOrderOf P = ell ∧
        nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
          ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
            (complexConjugate ell index z) = cyclicKernel Point.xCoord P ((ell-1)/2) := by
  rw [canonical_native_kernel_eq_indexed zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
    targetFourNZ dualGuard]
  exact canonical_indexed_kernel_is_cyclic z ell large index fourNZ sixNZ

theorem canonical_native_kernel_divides :
    nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) ∣
      (SchoofTorsionRing.shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).preΨ (ell:Int) := by
  rw [canonical_native_kernel_eq_indexed zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
    targetFourNZ dualGuard]
  exact canonical_indexed_kernel_divides z ell large index fourNZ sixNZ

theorem canonical_native_kernel_monic_degree :
    let K := nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z)
    K.Monic ∧ K.natDegree = (ell-1)/2 := by
  dsimp only
  rw [canonical_native_kernel_eq_indexed zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
    targetFourNZ dualGuard]
  exact ⟨canonical_indexed_kernel_monic z ell large index fourNZ sixNZ,
    canonical_indexed_kernel_degree z ell large index fourNZ sixNZ⟩

theorem canonical_native_kernel_closed
    (Q : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point)
    (nonzero : Q ≠ 0)
    (root : (nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z)).eval (Point.xCoord Q) = 0) :
    ell • Q = 0 ∧ ∀ i : Fin ((ell-1)/2),
      (nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
        ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
          (complexConjugate ell index z)).eval (Point.xCoord (halfPoint Q ((ell-1)/2) i)) = 0 := by
  rw [canonical_native_kernel_eq_indexed zeta ell terms primitive index z fourNZ sixNZ dgNZ djNZ
    targetFourNZ dualGuard] at root ⊢
  exact ⟨canonical_indexed_kernel_annihilates z ell large index fourNZ sixNZ Q nonzero root,
    canonical_indexed_kernel_closed z ell large index fourNZ sixNZ Q nonzero root⟩

end Actual

end Cryptopals.SEACanonicalLiteralKernel59
