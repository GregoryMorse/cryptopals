import SEAThreeFiniteFrobenius

set_option autoImplicit false

/-! The generic level-three eta relation is the exact norm over all
actual cyclic order-three source-curve kernels. -/
namespace Cryptopals.SEAThreeEtaAlgebraicNorm

open Polynomial
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeEtaGenericRoots
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection

theorem relationFiber_map
    {K F : Type*} [Field K] [Field F]
    (f : K →+* F) (j : K) :
    (relationFiber j).map f = relationFiber (f j) := by
  simp [relationFiber, map_sub, map_ofNat]

theorem shortModel_map
    {K F : Type*} [Field K] [Field F]
    (f : K →+* F) (a b : K) :
    (shortModel a b).map f = shortModel (f a) (f b) := by
  ext <;> simp [shortModel, WeierstrassCurve.map]

theorem relation_fiber_eq_prod_roots
    {F : Type*} [Field F] [IsAlgClosed F]
    (j : F) (three : (3 : F) ≠ 0)
    (notZero : j ≠ 0) (not1728 : j ≠ 1728) :
    relationFiber j =
      ∏ h : (relationFiber j).rootSet F, (X - C h.1) := by
  classical
  let f := relationFiber j
  have separable : f.Separable :=
    generic_fiber_separable j three notZero not1728
  have nodup : f.roots.Nodup := Polynomial.nodup_roots separable
  have splits : f.Splits := by
    simpa using (IsAlgClosed.splits_domain (f := algebraMap F F) f)
  have monic : f.Monic := relation_fiber_monic j
  calc
    f = (f.roots.map fun h => X - C h).prod :=
      splits.eq_prod_roots_of_monic monic
    _ = ∏ h ∈ f.roots.toFinset, (X - C h) := by
      rw [← Multiset.toFinset_eq nodup]
      rfl
    _ = ∏ h : f.rootSet F, (X - C h.1) := by
      have rootSet : f.rootSet F = (f.roots.toFinset : Set F) := by
        simp [Polynomial.rootSet_def, Polynomial.aroots_def]
      have rootFin : (f.rootSet F).toFinset = f.roots.toFinset := by
        simp [rootSet]
      rw [← rootFin]
      exact (Finset.prod_set_coe _).symm

-- The local finite instance is needed to enumerate actual kernel lines.
set_option linter.style.haveILetI false
/-- The generic algebraic level-three eta fiber is the norm over every
actual cyclic order-three subgroup of the specified source curve. -/
theorem generic_eta_norm
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728) :
    relationFiber (shortModel A B).j =
      ∏ᶠ L : OrderThreeLines (shortModel A B).toAffine.Point,
        (X - C (etaOfLine A B two three notZero not1728 L).1) := by
  classical
  haveI : Finite (OrderThreeLines (shortModel A B).toAffine.Point) :=
    curve_order_three_lines_finite (shortModel A B) three
  letI : Fintype (OrderThreeLines (shortModel A B).toAffine.Point) :=
    Fintype.ofFinite _
  calc
    relationFiber (shortModel A B).j =
        ∏ h : (relationFiber (shortModel A B).j).rootSet F,
          (X - C h.1) :=
      relation_fiber_eq_prod_roots _ three notZero not1728
    _ = ∏ᶠ L : OrderThreeLines (shortModel A B).toAffine.Point,
          (X - C (etaOfLine A B two three notZero not1728 L).1) := by
      rw [finprod_eq_prod_of_fintype]
      apply Fintype.prod_equiv
        (etaRootLineEquiv A B two three notZero not1728)
      intro h
      simp [etaOfLine]

set_option linter.style.haveILetI true

/-- The finite-base-field eta relation, after coefficient extension to
an algebraically closed field, is the norm over actual geometric cyclic
order-three source kernels. -/
theorem base_field_generic_eta_norm
    {K F : Type*} [Field K] [Field F] [IsAlgClosed F]
    [Algebra K F] [DecidableEq F]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K F a)
      (algebraMap K F b)).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel (algebraMap K F a)
      (algebraMap K F b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K F a)
      (algebraMap K F b)).j ≠ 1728) :
    (relationFiber (shortModel a b).j).map (algebraMap K F) =
      ∏ᶠ L : OrderThreeLines (shortModel (algebraMap K F a)
        (algebraMap K F b)).toAffine.Point,
        (X - C (etaOfLine (algebraMap K F a)
          (algebraMap K F b) two three notZero not1728 L).1) := by
  have jbase : algebraMap K F (shortModel a b).j =
      (shortModel (algebraMap K F a) (algebraMap K F b)).j := by
    simpa only [shortModel_map] using
      ((shortModel a b).map_j (algebraMap K F)).symm
  rw [relationFiber_map, jbase]
  exact generic_eta_norm _ _ two three notZero not1728

end Cryptopals.SEAThreeEtaAlgebraicNorm
