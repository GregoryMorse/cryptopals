import SEAThreeKernelTransport
import SEAElkiesQuotient

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! A level-three eta root supplies an actual cyclic kernel on its
source curve. Apply the already verified general Vélu construction to
obtain the separable degree-three isogeny. Identification of this
quotient with the explicit eta target is handled separately. -/
namespace Cryptopals.SEAThreeKernelIsogeny

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeKernelTransport

theorem eta_root_gives_three_isogeny
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (constant : (729 : F) ≠ 0)
    (root : (relationFiber E.j).eval h = 0) :
    ∃ P : E.toAffine.Point, addOrderOf P = 3 ∧
      ∃ V : WeierstrassCurve F, V.IsElliptic ∧
        ∃ phi : TauCeti.Isogeny E.toAffine V.toAffine,
          phi.degree = 3 ∧ phi.inseparableDegree = 1 ∧
          phi.ker = AddSubgroup.zmultiples
            (WeierstrassCurve.Affine.Point.equivBaseChangeSelf E P) := by
  obtain ⟨P, order⟩ :=
    eta_root_gives_source_three_torsion E h constant root
  let e := WeierstrassCurve.Affine.Point.equivBaseChangeSelf E
  obtain ⟨V, smooth, phi, degree, kernel, separable, _, _⟩ :=
    SEAElkiesQuotient.cyclic_quotient E.toAffine (e P) 3
      (by omega) ((e.addOrderOf_eq P).trans order)
  letI := separable
  exact ⟨P, order, V, smooth, phi, degree,
    phi.inseparableDegree_eq_one_of_isSeparable, kernel⟩

end Cryptopals.SEAThreeKernelIsogeny
