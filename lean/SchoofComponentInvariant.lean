import SchoofRetryController
import Mathlib.FieldTheory.IsAlgClosed.Basic

/-! Reachable component invariants for the actual factor/sign controller.
A positive-degree factor has geometric points, even when it has no roots
in the prime field. A stored linear sign must satisfy the curve equation
modulo that factor; its mere presence in an option is not a certificate. -/
namespace Cryptopals.SchoofComponentInvariant

open Polynomial
open Cryptopals.SchoofSplitTermination

variable {F K : Type*} [Field F] [Field K]

structure Valid (original f : Polynomial F) (component : RuntimeComponent F) : Prop where
  monic : component.modulus.Monic
  positive : 0 < component.modulus.natDegree
  divides : component.modulus ∣ original
  sign : ∀ root, component.yRoot = some root → component.modulus ∣ root ^ 2 - f

theorem initial_valid (original f : Polynomial F)
    (monic : original.Monic) (positive : 0 < original.natDegree) :
    Valid original f ⟨original, none⟩ := by
  refine ⟨monic, positive, dvd_rfl, ?_⟩
  intro root selected
  cases selected

theorem valid_squarefree (original f : Polynomial F) (component : RuntimeComponent F)
    (valid : Valid original f component) (squarefree : Squarefree original) :
    Squarefree component.modulus :=
  Squarefree.squarefree_of_dvd valid.divides squarefree

theorem factor_children_valid (original f left right : Polynomial F)
    (yRoot : Option (Polynomial F))
    (parent : Valid original f ⟨left * right, yRoot⟩)
    (leftMonic : left.Monic) (rightMonic : right.Monic)
    (leftPositive : 0 < left.natDegree) (rightPositive : 0 < right.natDegree) :
    Valid original f ⟨left, yRoot⟩ ∧ Valid original f ⟨right, yRoot⟩ := by
  have leftDivides : left ∣ left * right := ⟨right, rfl⟩
  have rightDivides : right ∣ left * right := ⟨left, by ring⟩
  constructor
  · refine ⟨leftMonic, leftPositive, leftDivides.trans parent.divides, ?_⟩
    intro root selected
    exact leftDivides.trans (parent.sign root selected)
  · refine ⟨rightMonic, rightPositive, rightDivides.trans parent.divides, ?_⟩
    intro root selected
    exact rightDivides.trans (parent.sign root selected)

/-- The selected source root satisfies the curve equation in the whole
polynomial quotient, rather than only at rational roots. -/
theorem selected_root_square_divisible (modulus u v f inverse quotient : Polynomial F)
    (monic : modulus.Monic)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    modulus ∣ (((-u) * inverse) %ₘ modulus) ^ 2 - f := by
  obtain ⟨normQuotient, normEquation⟩ :=
    (Polynomial.modByMonic_eq_zero_iff_dvd monic).mp normZero
  let candidate := (-u) * inverse
  have candidateSquare : modulus ∣ candidate ^ 2 - f := by
    refine ⟨normQuotient * inverse ^ 2 + f * quotient * (modulus * quotient + 2), ?_⟩
    calc
      candidate ^ 2 - f = (u ^ 2 - v ^ 2 * f) * inverse ^ 2 +
          f * ((v * inverse) ^ 2 - 1) := by dsimp only [candidate]; ring
      _ = (modulus * normQuotient) * inverse ^ 2 +
          f * ((modulus * quotient + 1) ^ 2 - 1) := by rw [normEquation, certificate]
      _ = modulus * (normQuotient * inverse ^ 2 +
          f * quotient * (modulus * quotient + 2)) := by ring
  have squareDifference : modulus ∣ (candidate %ₘ modulus) ^ 2 - candidate ^ 2 := by
    refine ⟨(modulus * (candidate /ₘ modulus) - 2 * candidate) *
      (candidate /ₘ modulus), ?_⟩
    rw [Polynomial.modByMonic_eq_sub_mul_div]
    ring
  convert dvd_add squareDifference candidateSquare using 1
  dsimp only [candidate]
  ring

theorem signed_children_valid (original modulus u v f inverse quotient : Polynomial F)
    (parent : Valid original f ⟨modulus, none⟩)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (certificate : v * inverse = modulus * quotient + 1) :
    Valid original f ⟨modulus, some (((-u) * inverse) %ₘ modulus)⟩ ∧
      Valid original f ⟨modulus, some (-(((-u) * inverse) %ₘ modulus))⟩ := by
  have rootSquare := selected_root_square_divisible modulus u v f inverse quotient
    parent.monic normZero certificate
  constructor
  · refine ⟨parent.monic, parent.positive, parent.divides, ?_⟩
    intro root selected
    have same := Option.some.inj selected
    rw [← same]
    exact rootSquare
  · refine ⟨parent.monic, parent.positive, parent.divides, ?_⟩
    intro root selected
    have same := Option.some.inj selected
    rw [← same, neg_sq]
    exact rootSquare

/-- Replacing a stored reduced cubic by the original cubic is sound when
their difference is divisible by the current component modulus. -/
theorem valid_curve_congr (original f g : Polynomial F)
    (component : RuntimeComponent F) (valid : Valid original f component)
    (curveDifference : component.modulus ∣ f - g) :
    Valid original g component := by
  refine ⟨valid.monic, valid.positive, valid.divides, ?_⟩
  intro root selected
  convert dvd_add (valid.sign root selected) curveDifference using 1 <;> ring

theorem original_root (hom : F →+* K) (original f : Polynomial F)
    (component : RuntimeComponent F) (valid : Valid original f component)
    (x : K) (root : component.modulus.eval₂ hom x = 0) :
    original.eval₂ hom x = 0 := by
  obtain ⟨quotient, reconstruction⟩ := valid.divides
  rw [reconstruction, eval₂_mul, root, zero_mul]

/-- The initial cubic inverse still excludes y=0 on every reachable
component, including either sign child and every extension field. -/
theorem geometric_y_nonzero (hom : F →+* K)
    (original f inverse quotient : Polynomial F)
    (component : RuntimeComponent F) (valid : Valid original f component)
    (certificate : f * inverse = original * quotient + 1)
    (x y : K) (compatible : component.compatibleOver hom f x y) : y ≠ 0 := by
  have root := original_root hom original f component valid x compatible.1
  have inverseLaw := SchoofSplitExtension.inverse_at_root hom original f inverse
    quotient x root certificate
  intro zeroY
  have zeroF : f.eval₂ hom x = 0 := by
    have curve := compatible.2.1
    simpa only [zeroY, zero_pow (by decide : (2 : Nat) ≠ 0)] using curve.symm
  simp only [zeroF, zero_mul, zero_ne_one] at inverseLaw

/-- Every valid component has a point in an algebraically closed extension.
No rational-root assumption and no assumed nonempty-leaf certificate is
needed. This includes the stored sign on linear components. -/
theorem geometric_nonempty [IsAlgClosed K] (hom : F →+* K)
    (original f : Polynomial F) (component : RuntimeComponent F)
    (valid : Valid original f component) :
    ∃ x y, component.compatibleOver hom f x y := by
  have mappedDegree : 0 < (component.modulus.map hom).natDegree := by
    rw [Polynomial.natDegree_map_eq_of_injective hom.injective]
    exact valid.positive
  have degreeNonzero : (component.modulus.map hom).degree ≠ 0 := by
    intro zeroDegree
    have zeroNat : (component.modulus.map hom).natDegree = 0 := by
      exact Polynomial.natDegree_eq_zero_iff_degree_le_zero.mpr zeroDegree.le
    omega
  obtain ⟨x, root⟩ := IsAlgClosed.exists_root (component.modulus.map hom) degreeNonzero
  have rootOver : component.modulus.eval₂ hom x = 0 := by
    simpa only [Polynomial.IsRoot, Polynomial.eval_map] using root
  cases selected : component.yRoot with
  | none =>
    obtain ⟨y, curve⟩ := IsAlgClosed.exists_pow_nat_eq (f.eval₂ hom x) (by decide : 0 < 2)
    refine ⟨x, y, rootOver, curve, ?_⟩
    simp only [selected]
  | some yRoot =>
    obtain ⟨quotient, certificate⟩ := valid.sign yRoot selected
    have evaluated := congrArg (fun poly : Polynomial F => poly.eval₂ hom x) certificate
    have curve : (yRoot.eval₂ hom x) ^ 2 = f.eval₂ hom x := by
      apply sub_eq_zero.mp
      simpa only [eval₂_sub, eval₂_pow, eval₂_mul, rootOver, zero_mul] using evaluated
    refine ⟨x, yRoot.eval₂ hom x, rootOver, curve, ?_⟩
    simp only [selected]

/-- The source's repeated-sign guard is justified on every valid positive
component by its initial cubic inverse. A root in the algebraic closure
suffices; the component need not have a rational point. -/
theorem selected_root_ne_neg [IsAlgClosed K] (hom : F →+* K)
    (original modulus u v f inverseV quotientV inverseF quotientF : Polynomial F)
    (parent : Valid original f ⟨modulus, none⟩)
    (twoNonzero : (2 : K) ≠ 0)
    (normZero : (u ^ 2 - v ^ 2 * f) %ₘ modulus = 0)
    (vCertificate : v * inverseV = modulus * quotientV + 1)
    (fCertificate : f * inverseF = original * quotientF + 1) :
    (((-u) * inverseV) %ₘ modulus) ≠ -(((-u) * inverseV) %ₘ modulus) := by
  obtain ⟨factor, originalEquation⟩ := parent.divides
  have restricted : f * inverseF = modulus * (factor * quotientF) + 1 := by
    rw [fCertificate, originalEquation]
    ring
  obtain ⟨x, y, compatible⟩ := geometric_nonempty hom original f ⟨modulus, none⟩ parent
  have distinct := SchoofSplitExtension.signed_roots_distinct hom
    modulus u v f inverseV quotientV inverseF (factor * quotientF) x twoNonzero
    compatible.1 normZero vCertificate restricted
  intro repeated
  apply distinct
  simpa only [eval₂_neg] using congrArg (fun poly : Polynomial F => poly.eval₂ hom x) repeated

end Cryptopals.SchoofComponentInvariant
