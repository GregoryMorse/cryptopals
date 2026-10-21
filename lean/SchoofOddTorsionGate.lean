import SchoofTorsionCountBridge
import SchoofPsi3Frobenius
import Mathlib.FieldTheory.Separable

/-! Reduce every higher odd Schoof derivative/cubic initialization check to
    the two genuine geometric obligations: the full prime-to-characteristic
    torsion cardinality and division-polynomial vanishing on that torsion. -/
namespace Cryptopals.SchoofOddTorsionGate

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofOddDegree
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofCheckedDecision
open Polynomial

/-- A prime-field polynomial's roots are closed under the exact
    coordinate-power step used by both Schoof implementations. This applies
    to the represented low-first host arrays before any division-polynomial
    or torsion theorem is available. -/
theorem prime_field_root_frobenius_closed
    (p : ℕ) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [CharP K p]
    (hom : ZMod p →+* K) (poly : Polynomial (ZMod p))
    (x : K) (root : poly.eval₂ hom x = 0) :
    poly.eval₂ hom (x ^ p) = 0 := by
  let F := frobenius K p
  have coefficientsFixed : F.comp hom = hom := by
    ext z
    simp [F, RingHom.comp_apply, frobenius_def, ← map_pow,
      ZMod.pow_card]
  have evaluation := poly.hom_eval₂ hom F x
  rw [coefficientsFixed] at evaluation
  have hp : p ≠ 0 := (Fact.out : Nat.Prime p).ne_zero
  simpa [F, frobenius_def, root, hp] using evaluation.symm

/-- A nonzero represented prime-field polynomial has a finite geometric
    root set, and concrete `p`-power Frobenius permutes that set. This is
    the root-level invariant needed by the host's factor-splitting scan. -/
theorem prime_field_root_frobenius_bijOn
    (p : ℕ) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [CharP K p]
    (hom : ZMod p →+* K) (poly : Polynomial (ZMod p))
    (nonzero : poly ≠ 0) :
    Set.BijOn (fun x : K => x ^ p)
      {x : K | poly.eval₂ hom x = 0}
      {x : K | poly.eval₂ hom x = 0} := by
  have nonzeroMap : poly.map hom ≠ 0 :=
    Polynomial.map_ne_zero nonzero
  have finite : ({x : K | poly.eval₂ hom x = 0} : Set K).Finite := by
    simpa only [Polynomial.eval₂_eq_eval_map, Polynomial.IsRoot] using
      (Polynomial.finite_setOfPred_isRoot nonzeroMap)
  have mapsTo : Set.MapsTo (fun x : K => x ^ p)
      {x : K | poly.eval₂ hom x = 0}
      {x : K | poly.eval₂ hom x = 0} := by
    intro x root
    exact prime_field_root_frobenius_closed p hom poly x root
  have injective : Function.Injective (fun x : K => x ^ p) := by
    intro x y equal
    apply (frobenius K p).injective
    simpa only [frobenius_def] using equal
  exact (finite.injOn_iff_bijOn_of_mapsTo mapsTo).mp injective.injOn

/-- Every classical division polynomial of an integer-defined short curve
    is fixed by coefficient Frobenius in characteristic `p`. Consequently
    its full geometric root set is stable under `x ↦ x^p`, independently of
    the still-open higher-index torsion characterization. -/
theorem classical_root_frobenius_closed
    (p : ℕ) [Fact (Nat.Prime p)] (a b n : ℤ)
    {K : Type*} [Field K] [CharP K p]
    (x : K)
    (root : ((shortCurve (a : K) (b : K)).preΨ n).eval x = 0) :
    ((shortCurve (a : K) (b : K)).preΨ n).eval (x ^ p) = 0 := by
  let F := frobenius K p
  let psi := (shortCurve (a : K) (b : K)).preΨ n
  have curveMap :
      (shortCurve (a : K) (b : K)).map F =
        shortCurve (a : K) (b : K) := by
    ext <;> simp [shortCurve, F]
  have psiMap : psi.map F = psi := by
    change ((shortCurve (a : K) (b : K)).preΨ n).map F = _
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have evaluation := psi.eval_map_apply F x
  rw [psiMap] at evaluation
  have hp : p ≠ 0 := (Fact.out : Nat.Prime p).ne_zero
  simpa [F, frobenius_def, psi, root, hp] using evaluation

/-- The classical odd division polynomial stays nonzero after base change
    to any extension field when the auxiliary prime differs from the field
    characteristic. -/
theorem odd_extension_polynomial_nonzero
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    {K : Type*} [Field K] [Algebra (ZMod p) K] :
    ((shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ
        (ell : ℤ)) ≠ 0 := by
  let hom := algebraMap (ZMod p) K
  let basePsi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)
  have degree : basePsi.natDegree = (ell ^ 2 - 1) / 2 :=
    odd_classical_degree p a b ell odd primeToField
  have positive : 0 < (ell ^ 2 - 1) / 2 := by
    have lower : 3 ≤ ell := by omega
    have square : 9 ≤ ell ^ 2 := by nlinarith
    omega
  have baseNonzero : basePsi ≠ 0 := by
    intro zero
    simp [zero] at degree
    omega
  have curveMap :
      (shortCurve (a : ZMod p) (b : ZMod p)).map hom =
        shortCurve (hom (a : ZMod p)) (hom (b : ZMod p)) := by
    ext <;> simp [shortCurve]
  have mapped : basePsi.map hom =
      (shortCurve (hom (a : ZMod p))
        (hom (b : ZMod p))).preΨ (ell : ℤ) := by
    change ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
      (ell : ℤ)).map hom = _
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  rw [← mapped]
  exact Polynomial.map_ne_zero baseNonzero

/-- Frobenius permutes every geometric root of a higher odd classical
    division polynomial. This unconditional root action does not invoke
    the torsion-point count or the multiplication formula. -/
theorem classical_odd_roots_frobenius_bijOn
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [CharP K p] :
    Set.BijOn (fun x : K => x ^ p)
      {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0}
      {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0} := by
  have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by
    exact map_intCast (algebraMap (ZMod p) K) a
  have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by
    exact map_intCast (algebraMap (ZMod p) K) b
  have nonzero : ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)) ≠ 0 := by
    simpa only [ha, hb] using
      (odd_extension_polynomial_nonzero p a b ell odd large
        primeToField (K := K))
  have finite : ({x : K |
      ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0} :
      Set K).Finite := by
    simpa only [Polynomial.IsRoot] using
      (Polynomial.finite_setOfPred_isRoot nonzero)
  have mapsTo : Set.MapsTo (fun x : K => x ^ p)
      {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0}
      {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0} := by
    intro x root
    exact classical_root_frobenius_closed p a b (ell : ℤ) x root
  have injective : Function.Injective (fun x : K => x ^ p) := by
    intro x y equal
    apply (frobenius K p).injective
    simpa only [frobenius_def] using equal
  exact (finite.injOn_iff_bijOn_of_mapsTo mapsTo).mp injective.injOn

/-- Classical squarefreeness gives the exact number of geometric odd
    division-polynomial roots. Together with the unconditional Frobenius
    closure, this yields a finite permutation of precisely the expected
    `(ell²-1)/2` x-coordinates, without presupposing the torsion count. -/
theorem classical_odd_roots_card_and_frobenius
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (squarefree : Squarefree
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)))
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p] :
    Fintype.card
        (((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
          (ell : ℤ)).rootSet K) = (ell ^ 2 - 1) / 2 ∧
      Set.BijOn (fun x : K => x ^ p)
        {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0}
        {x : K | ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval x = 0} := by
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)
  have nonzero : psi ≠ 0 := by
    exact (shortCurve (a : ZMod p) (b : ZMod p)).preΨ_ne_zero
      (by exact_mod_cast primeToField)
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have roots : Fintype.card (psi.rootSet K) = psi.natDegree :=
    (Polynomial.card_rootSet_eq_natDegree_iff_of_splits
      nonzero (IsAlgClosed.splits _)).mpr separable
  constructor
  · exact roots.trans (odd_classical_degree p a b ell odd primeToField)
  · exact classical_odd_roots_frobenius_bijOn
      p a b ell odd large primeToField (K := K)

/-- A complete root-to-torsion correspondence plus classical
    squarefreeness forces the full nonzero `ell`-torsion cardinality.
    This removes the torsion count as an independent premise once the
    division-polynomial multiplication law has been established. -/
theorem odd_torsion_card_of_squarefree_and_root_law
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (primeToField : (ell : ZMod p) ≠ 0)
    (squarefree : Squarefree
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)))
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (vanishes : ∀ point :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point,
      point ≠ 0 → ell • point = 0 →
        xCoord (a : K) (b : K) point ∈
          ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
            (ell : ℤ)).rootSet K)
    (lifts : ∀ x ∈
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ
        (ell : ℤ)).rootSet K,
      ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point,
        point ≠ 0 ∧ ell • point = 0 ∧
          xCoord (a : K) (b : K) point = x) :
    ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point |
      point ≠ 0 ∧ ell • point = 0} : Set _).ncard = ell ^ 2 - 1 := by
  let psi := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : ℤ)
  have nonzero : psi ≠ 0 :=
    (shortCurve (a : ZMod p) (b : ZMod p)).preΨ_ne_zero
      (by exact_mod_cast primeToField)
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have rootCount : Fintype.card (psi.rootSet K) = (ell ^ 2 - 1) / 2 := by
    exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
      nonzero (IsAlgClosed.splits _)).mpr separable).trans
        (odd_classical_degree p a b ell odd primeToField)
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootsCard : roots.card = (ell ^ 2 - 1) / 2 := by
    rw [rootFinite.card_toFinset]
    exact rootCount
  obtain ⟨finite, doubled⟩ :=
    odd_torsion_card_of_exact_x_roots (a : K) (b : K) ell odd roots
      (by
        intro point nonzero killed
        exact rootFinite.mem_toFinset.mpr (vanishes point nonzero killed))
      (by
        intro x member
        exact lifts x (rootFinite.mem_toFinset.mp member))
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootsCard]
  obtain ⟨k, hk⟩ := odd
  have square : ell ^ 2 = 2 * (2 * k ^ 2 + 2 * k) + 1 := by
    rw [hk]
    ring
  have squareEven : ell ^ 2 - 1 = 2 * (2 * k ^ 2 + 2 * k) := by
    omega
  rw [squareEven]
  omega

/-- The `ell²-1` nonzero geometric torsion count and the actual classical
    division-polynomial identity produce every distinct x-root needed by
    the source-shaped Schoof checks. Finiteness and sign closure are
    derived, rather than supplied by the caller. -/
theorem odd_full_roots_from_torsion_count
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic]
    (full : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point |
        point ≠ 0 ∧ ell • point = 0} : Set _).ncard = ell ^ 2 - 1)
    (vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
          ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ
            (ell : ℤ)).eval
          (xCoord ((algebraMap (ZMod p) K) (a : ZMod p))
            ((algebraMap (ZMod p) K) (b : ZMod p)) point) = 0) :
    ∃ roots : Finset K,
      (∀ x ∈ roots,
        ((shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
          ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ
            (ell : ℤ)).eval x = 0) ∧
      (ell ^ 2 - 1) / 2 ≤ roots.card := by
  let curveA := (algebraMap (ZMod p) K) (a : ZMod p)
  let curveB := (algebraMap (ZMod p) K) (b : ZMod p)
  let psi := (shortCurve curveA curveB).preΨ (ell : ℤ)
  have nonzero : psi ≠ 0 :=
    odd_extension_polynomial_nonzero p a b ell odd large primeToField
  exact full_roots_of_odd_torsion curveA curveB ell odd psi nonzero
    vanishes full

/-- The complete higher-odd initialization reduction for both host
    Schoof counters. The only additional geometric facts required are
    the true `ell²-1` nonzero torsion cardinality and the classical
    division-polynomial vanishing law on that torsion. -/
theorem initial_checks_of_odd_torsion_law
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    (source : Tagged (List ℤ))
    (represents : castTagged p source =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : ℤ))
    (initial cubicArray : List ℤ) (scalar : ZMod p)
    (scalarNonzero : scalar ≠ 0)
    (modulusRepresentation :
      fromCoefficients (castCoefficients p (initial ++ [1])) =
        fromCoefficients (castCoefficients p source.coefficient) * C scalar)
    (canonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (cubicCanonical : normalizeFieldArray p cubicArray = cubicArray)
    (cubicRepresentation :
      fromCoefficients (castCoefficients p cubicArray) =
        cubic (a : ZMod p) (b : ZMod p))
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic]
    (full : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point |
        point ≠ 0 ∧ ell • point = 0} : Set _).ncard = ell ^ 2 - 1)
    (vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve ((algebraMap (ZMod p) K) (a : ZMod p))
          ((algebraMap (ZMod p) K) (b : ZMod p))).preΨ
            (ell : ℤ)).eval
          (xCoord ((algebraMap (ZMod p) K) (a : ZMod p))
            ((algebraMap (ZMod p) K) (b : ZMod p)) point) = 0) :
    CheckedInverse p initial
        (normalizeFieldArray p (integerDerivative p (initial ++ [1]))) ∧
      CheckedInverse p initial cubicArray := by
  obtain ⟨roots, rootLaw, enough⟩ :=
    odd_full_roots_from_torsion_count p a b ell odd large
      primeToField full vanishes
  exact Cryptopals.SchoofRootCount.source_odd_initial_checks_of_classical_roots
    p a b nonsingular ell odd large primeToField source represents
    initial cubicArray scalar scalarNonzero modulusRepresentation
    canonical cubicCanonical cubicRepresentation roots rootLaw enough

/-- The same polynomial-vanishing law makes the full torsion kernel
    finite, so every injective group endomorphism acts bijectively on it.
    This is the finite-action fact required before the Frobenius trace
    argument, and it does not assume the torsion cardinality. -/
theorem injective_endomorphism_bijOn_polynomial_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (ell : ℕ) (psi : Polynomial K) (nonzeroPsi : psi ≠ 0)
    (vanishes : ∀ point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Point,
      point ≠ 0 → ell • point = 0 → psi.eval (xCoord a b point) = 0)
    (f : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point →+
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (injective : Function.Injective f) :
    Set.BijOn f
      {point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point |
        ell • point = 0}
      {point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point |
        ell • point = 0} := by
  let nonzero : Set (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    {point | point ≠ 0 ∧ ell • point = 0}
  have nonzeroFinite : nonzero.Finite :=
    torsion_finite_of_polynomial_vanishing a b ell psi nonzeroPsi vanishes
  have full : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point | ell • point = 0} : Set _) =
      insert 0 nonzero := by
    ext point
    constructor
    · intro killed
      by_cases zero : point = 0
      · exact Set.mem_insert_iff.mpr (Or.inl zero)
      · exact Set.mem_insert_iff.mpr (Or.inr ⟨zero, killed⟩)
    · intro member
      rcases Set.mem_insert_iff.mp member with zero | other
      · subst point
        simp
      · exact other.2
  have finite : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      a b).Point | ell • point = 0} : Set _).Finite := by
    rw [full]
    exact nonzeroFinite.insert 0
  exact Cryptopals.SchoofPsi3Frobenius.injective_endomorphism_bijOn_torsion
    f injective ell finite

/-- For every odd auxiliary prime, classical division-polynomial vanishing
    already implies that the actual coordinate-power Frobenius permutes its
    geometric torsion kernel. The cardinality theorem is not needed here. -/
theorem frobenius_bijOn_odd_torsion_of_vanishing
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (vanishes : ∀ point :
      (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval
          (xCoord (a : K) (b : K) point) = 0) :
    Set.BijOn (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) a b p)
      {point : (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point | ell • point = 0}
      {point : (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point | ell • point = 0} := by
  have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by
    exact map_intCast (algebraMap (ZMod p) K) a
  have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by
    exact map_intCast (algebraMap (ZMod p) K) b
  have nonzero : ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)) ≠ 0 := by
    simpa only [ha, hb] using
      (odd_extension_polynomial_nonzero p a b ell odd large
        primeToField (K := K))
  exact injective_endomorphism_bijOn_polynomial_torsion
    (a : K) (b : K) ell _ nonzero vanishes
    (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) a b p)
    (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) a b p)

/-- The concrete Frobenius permutation also preserves the classical
    division-polynomial root family, with precisely the coordinate-power
    action used by the source trace scan. -/
theorem frobenius_preserves_odd_torsion_root
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (vanishes : ∀ point :
      (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point,
      point ≠ 0 → ell • point = 0 →
        ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval
          (xCoord (a : K) (b : K) point) = 0)
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (nonzero : point ≠ 0) (torsion : ell • point = 0) :
    ((shortCurve (a : K) (b : K)).preΨ (ell : ℤ)).eval
      ((xCoord (a : K) (b : K) point) ^ p) = 0 := by
  let f := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) a b p
  have imageNonzero : f point ≠ 0 := by
    intro zero
    exact nonzero
      ((Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
        (K := K) a b p) (by simpa [f] using zero))
  have imageTorsion : ell • f point = 0 := by
    rw [← map_nsmul, torsion, map_zero]
  have imageRoot := vanishes (f point) imageNonzero imageTorsion
  have xPower : xCoord (a : K) (b : K) (f point) =
      (xCoord (a : K) (b : K) point) ^ p := by
    cases point with
    | zero => exact False.elim (nonzero rfl)
    | some x y h =>
        obtain ⟨h', eq⟩ :=
          Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
            (K := K) a b p x y h
        rw [eq]
        simp [xCoord, pointX, Cryptopals.SchoofProjectiveGroup.groupAffine]
  rw [xPower] at imageRoot
  exact imageRoot

end Cryptopals.SchoofOddTorsionGate
