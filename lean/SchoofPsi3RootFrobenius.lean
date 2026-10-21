import SchoofPsi3RootDiscriminant
import SchoofFrobeniusVandermonde
import SchoofPsi3TorsionCount
import SchoofFrobeniusPoint

/-! Frobenius stability of the actual three-division roots over a prime
    field, preparatory to turning its action into a four-root permutation. -/
namespace Cryptopals.SchoofPsi3RootFrobenius

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi3DiscriminantMatrix
open Cryptopals.SchoofPsi3ActualDiscriminant
open Polynomial

theorem hostPsi3_rootSet_card_four
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod p) K] :
    Fintype.card ((hostPsi3 (a : K) (b : K)).rootSet K) = 4 := by
  have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) :=
    map_intCast _ a
  have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) :=
    map_intCast _ b
  have three : (3 : K) ≠ 0 := by
    have base : (3 : ZMod p) ≠ 0 :=
      Cryptopals.SchoofPsi3Initial.three_nonzero p large
    intro zero
    exact base ((FaithfulSMul.algebraMap_injective (ZMod p) K)
      (show (algebraMap (ZMod p) K) (3 : ZMod p) =
        (algebraMap (ZMod p) K) 0 by
        calc
          _ = (3 : K) := map_natCast _ 3
          _ = 0 := zero
          _ = (algebraMap (ZMod p) K) 0 := (map_zero _).symm))
  have same : (hostPsi3 (a : K) (b : K)).rootSet K =
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)).rootSet K := by
    ext x
    have host_ne : hostPsi3 (a : K) (b : K) ≠ 0 := by
      intro zero
      have degree := depressedQuartic_natDegree
        3 (6 * (a : K)) (12 * (b : K)) (-(a : K) ^ 2) three
      rw [← hostPsi3_eq_depressedQuartic, zero] at degree
      norm_num at degree
    rw [Polynomial.mem_rootSet_of_ne
      host_ne]
    simpa [ha, hb, Polynomial.aeval_def] using
      Cryptopals.SchoofPsi3TorsionCount.psi3_host_root_iff_rootSet
        p a b large x
  have typeeq : (↥((hostPsi3 (a : K) (b : K)).rootSet K)) =
      (↥(((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)).rootSet K)) :=
    congrArg (fun s : Set K => {x : K // x ∈ s}) same
  exact (Fintype.card_congr' typeeq).trans
    (Cryptopals.SchoofPsi3TorsionCount.psi3_rootSet_card_four
      p a b large nonsingular)

theorem hostPsi3_frobenius_fixed
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p] (a b : ℤ) :
    (hostPsi3 (a : K) (b : K)).map (frobenius K p) =
      hostPsi3 (a : K) (b : K) := by
  have h3 : (frobenius K p) (3 : K) = 3 := map_natCast _ 3
  have h6 : (frobenius K p) (6 : K) = 6 := map_natCast _ 6
  have h12 : (frobenius K p) (12 : K) = 12 := map_natCast _ 12
  simp [hostPsi3, h3, h6, h12]

theorem hostPsi3_frobenius_root
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p] (a b : ℤ) (x : K)
    (root : (hostPsi3 (a : K) (b : K)).eval x = 0) :
    (hostPsi3 (a : K) (b : K)).eval (x ^ p) = 0 := by
  have image := Polynomial.eval_map_apply
    (p := hostPsi3 (a : K) (b : K)) (f := frobenius K p) x
  rw [hostPsi3_frobenius_fixed p a b] at image
  change (hostPsi3 (a : K) (b : K)).eval (x ^ p) =
    (frobenius K p) ((hostPsi3 (a : K) (b : K)).eval x) at image
  rwa [root, map_zero] at image

theorem hostPsi3_nonzero
    {K : Type*} [Field K] (a b : K) (three : (3 : K) ≠ 0) :
    hostPsi3 a b ≠ 0 := by
  intro zero
  have degree := depressedQuartic_natDegree
    3 (6 * a) (12 * b) (-a ^ 2) three
  rw [← hostPsi3_eq_depressedQuartic, zero] at degree
  norm_num at degree

noncomputable def rootFrobeniusPerm
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0) :
    Equiv.Perm ((hostPsi3 (a : K) (b : K)).rootSet K) := by
  let f := hostPsi3 (a : K) (b : K)
  have f_ne : f ≠ 0 := hostPsi3_nonzero _ _ three
  let step : f.rootSet K → f.rootSet K := fun root =>
    ⟨root.1 ^ p,
      (Polynomial.mem_rootSet_of_ne f_ne).mpr
        (by
          have base : f.eval root.1 = 0 := by
            simpa [Polynomial.aeval_def] using
              (Polynomial.mem_rootSet_of_ne f_ne).mp root.2
          exact hostPsi3_frobenius_root p a b root.1 base)⟩
  have injective : Function.Injective step := by
    intro x y equal
    apply Subtype.ext
    have power : x.1 ^ p = y.1 ^ p := congrArg Subtype.val equal
    exact (frobenius K p).injective power
  exact Equiv.ofBijective step
    (Finite.injective_iff_bijective.mp injective)

theorem rootFrobeniusPerm_apply
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K) :
    ((rootFrobeniusPerm p a b three root :
      (hostPsi3 (a : K) (b : K)).rootSet K) : K) = root.1 ^ p := by
  rfl

theorem rootFrobeniusPerm_fixed_of_base_coordinate
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (base : ZMod p)
    (coordinate : (ZMod.castHom (m := p) dvd_rfl K) base = root.1) :
    rootFrobeniusPerm p a b three root = root := by
  apply Subtype.ext
  rw [rootFrobeniusPerm_apply]
  exact (Cryptopals.SchoofFrobeniusPoint.frobenius_fixed_iff_zmod_cast
    p root.1).mpr ⟨base, coordinate⟩

theorem rootFrobeniusPerm_no_fixed_of_no_base_root
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K) :
    rootFrobeniusPerm p a b three root ≠ root := by
  intro fixed
  let φ := ZMod.castHom (m := p) dvd_rfl K
  have xFixed : (root : K) ^ p = root := by
    have equal := congrArg Subtype.val fixed
    simpa only [rootFrobeniusPerm_apply] using equal
  obtain ⟨x, xMap⟩ :=
    (Cryptopals.SchoofFrobeniusPoint.frobenius_fixed_iff_zmod_cast
      p (root : K)).mp xFixed
  have xMap' : φ x = (root : K) := xMap
  have rootEval : (hostPsi3 (a : K) (b : K)).eval (root : K) = 0 := by
    have polynomialNe := hostPsi3_nonzero (a : K) (b : K) three
    simpa [Polynomial.aeval_def] using
      (Polynomial.mem_rootSet_of_ne polynomialNe).mp root.2
  have baseEval :
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x = 0 := by
    apply φ.injective
    have mapped : φ ((hostPsi3 (a : ZMod p) (b : ZMod p)).eval x) =
        (hostPsi3 (a : K) (b : K)).eval (root : K) := by
      rw [hostPsi3_eval, hostPsi3_eval]
      simp only [map_mul, map_add, map_sub, map_pow,
        map_ofNat, map_intCast]
      rw [xMap']
    rw [mapped, rootEval, map_zero]
  exact noRoot x baseEval

noncomputable def rootEnumerationOfFactorization
    {K : Type*} [Field K] (a b : K)
    (three : (3 : K) ≠ 0)
    (card : Fintype.card ((hostPsi3 a b).rootSet K) = 4)
    (x y z : K)
    (factorization : hostPsi3 a b =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)))
    (vandermonde_ne :
      (Matrix.vandermonde ![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]).det ≠ 0) :
    Fin 4 ≃ (hostPsi3 a b).rootSet K := by
  let values : Fin 4 → K := ![x, y, z,
    Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]
  have f_ne := hostPsi3_nonzero a b three
  have isRoot (i : Fin 4) : (hostPsi3 a b).eval (values i) = 0 := by
    fin_cases i <;>
      simp [values, factorization, Polynomial.eval_mul]
  let toRoots : Fin 4 → (hostPsi3 a b).rootSet K := fun i =>
    ⟨values i, (Polynomial.mem_rootSet_of_ne f_ne).mpr
      (by simpa [Polynomial.aeval_def] using isRoot i)⟩
  have injective : Function.Injective toRoots := by
    intro i j equal
    have same : values i = values j := congrArg Subtype.val equal
    exact (Matrix.det_vandermonde_ne_zero_iff.mp vandermonde_ne) same
  exact Equiv.ofBijective toRoots
    ((Fintype.bijective_iff_injective_and_card toRoots).mpr
      ⟨injective, by simpa using card.symm⟩)

theorem rootEnumerationOfFactorization_apply
    {K : Type*} [Field K] (a b : K)
    (three : (3 : K) ≠ 0)
    (card : Fintype.card ((hostPsi3 a b).rootSet K) = 4)
    (x y z : K)
    (factorization : hostPsi3 a b =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)))
    (vandermonde_ne :
      (Matrix.vandermonde ![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]).det ≠ 0)
    (i : Fin 4) :
    ((rootEnumerationOfFactorization a b three card x y z
      factorization vandermonde_ne i : (hostPsi3 a b).rootSet K) : K) =
      (![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z] i) := by
  rfl

theorem exists_actual_root_index_perm
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0)
    (card : Fintype.card
      ((hostPsi3 (a : K) (b : K)).rootSet K) = 4)
    (x y z : K)
    (factorization : hostPsi3 (a : K) (b : K) =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)))
    (vandermonde_ne :
      (Matrix.vandermonde ![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]).det ≠ 0) :
    ∃ σ : Equiv.Perm (Fin 4),
      ∀ i, (![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]
          (σ i)) =
        (![x, y, z,
          Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z] i) ^ p := by
  let enum := rootEnumerationOfFactorization
    (a : K) (b : K) three card x y z factorization vandermonde_ne
  let σ : Equiv.Perm (Fin 4) :=
    (enum.trans (rootFrobeniusPerm p a b three)).trans enum.symm
  refine ⟨σ, ?_⟩
  intro i
  have transported : enum (σ i) =
      rootFrobeniusPerm p a b three (enum i) := by
    simp [σ]
  have coordinate := congrArg Subtype.val transported
  rw [rootFrobeniusPerm_apply] at coordinate
  simpa only [enum, rootEnumerationOfFactorization_apply] using coordinate

theorem sign_of_root_index_perm
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (a b : ℤ) (three : (3 : K) ≠ 0)
    (card : Fintype.card
      ((hostPsi3 (a : K) (b : K)).rootSet K) = 4)
    (x y z : K)
    (factorization : hostPsi3 (a : K) (b : K) =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)))
    (vandermonde_ne :
      (Matrix.vandermonde ![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]).det ≠ 0)
    (σ : Equiv.Perm (Fin 4))
    (permutes : ∀ i, (![x, y, z,
      Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]
        (σ i)) =
      (![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z] i) ^ p) :
    σ.sign = (rootFrobeniusPerm p a b three).sign := by
  classical
  let enum := rootEnumerationOfFactorization
    (a : K) (b : K) three card x y z factorization vandermonde_ne
  have conjugate : σ =
      (enum.trans (rootFrobeniusPerm p a b three)).trans enum.symm := by
    apply Equiv.ext
    intro i
    apply enum.injective
    simp only [Equiv.trans_apply, Equiv.apply_symm_apply]
    apply Subtype.ext
    rw [rootFrobeniusPerm_apply]
    simpa only [enum, rootEnumerationOfFactorization_apply] using permutes i
  rw [conjugate, Equiv.Perm.sign_trans_trans_symm]

theorem psi3_discriminant_base_change
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [CharP K p] :
    (ZMod.castHom (m := p) dvd_rfl K)
      (((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)).discr) =
      ((shortCurve (a : K) (b : K)).preΨ (3 : ℤ)).discr := by
  have threeBase : (3 : ZMod p) ≠ 0 :=
    Cryptopals.SchoofPsi3Initial.three_nonzero p large
  have threeK : (3 : K) ≠ 0 := by
    intro zero
    apply threeBase
    apply (ZMod.castHom (m := p) dvd_rfl K).injective
    calc
      (ZMod.castHom (m := p) dvd_rfl K) (3 : ZMod p) =
          (3 : K) := map_natCast _ 3
      _ = 0 := zero
      _ = (ZMod.castHom (m := p) dvd_rfl K) 0 := (map_zero _).symm
  rw [Cryptopals.SchoofPsi3ActualDiscriminant.shortCurve_psi3_discr
    (a : ZMod p) (b : ZMod p) threeBase,
    Cryptopals.SchoofPsi3ActualDiscriminant.shortCurve_psi3_discr
      (a : K) (b : K) threeK]
  simp only [map_mul, map_neg, map_pow, map_add, map_intCast]
  rw [show (ZMod.castHom (m := p) dvd_rfl K) (3 : ZMod p) = 3
      from map_natCast _ 3,
    show (ZMod.castHom (m := p) dvd_rfl K) (4 : ZMod p) = 4
      from map_natCast _ 4,
    show (ZMod.castHom (m := p) dvd_rfl K) (27 : ZMod p) = 27
      from map_natCast _ 27,
    show (ZMod.castHom (m := p) dvd_rfl K) (48 : ZMod p) = 48
      from map_natCast _ 48]

/-- A nonzero square root transforms by a scalar under Frobenius. Its
    square has a Frobenius-fixed square root exactly when that scalar is
    one. This is the field-theoretic parity step for the Vandermonde. -/
theorem frobenius_eigenvalue_one_iff_fixed_square_root
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (v d scalar : K) (v_ne : v ≠ 0)
    (square : v ^ 2 = d)
    (eigen : v ^ p = scalar * v) :
    scalar = 1 ↔ ∃ r : K, r ^ p = r ∧ r ^ 2 = d := by
  constructor
  · intro scalar_one
    refine ⟨v, ?_, square⟩
    simpa [scalar_one] using eigen
  · rintro ⟨r, fixed, root_square⟩
    have alternatives : v = r ∨ v = -r :=
      sq_eq_sq_iff_eq_or_eq_neg.mp (square.trans root_square.symm)
    have fixed_v : v ^ p = v := by
      rcases alternatives with same | opposite
      · simpa [same] using fixed
      · have fixed_neg : (-r) ^ p = -r := by
          calc
            (-r) ^ p = (frobenius K p) (-r) := rfl
            _ = -(frobenius K p) r := map_neg _ _
            _ = -r := by rw [show (frobenius K p) r = r from fixed]
        simpa [opposite] using fixed_neg
    have scalar_mul : scalar * v = 1 * v := by
      rw [← eigen, fixed_v, _root_.one_mul]
    exact (mul_right_cancel₀ v_ne scalar_mul)

theorem base_square_iff_frobenius_fixed_square_root
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (d : ZMod p) :
    IsSquare d ↔ ∃ r : K, r ^ p = r ∧ r ^ 2 =
      (ZMod.castHom (m := p) dvd_rfl K) d := by
  rw [isSquare_iff_exists_sq]
  constructor
  · rintro ⟨r, square⟩
    refine ⟨(ZMod.castHom (m := p) dvd_rfl K) r,
      (Cryptopals.SchoofFrobeniusPoint.frobenius_fixed_iff_zmod_cast
        p _).mpr ⟨r, rfl⟩, ?_⟩
    rw [← map_pow, ← square]
  · rintro ⟨r, fixed, square⟩
    obtain ⟨base, cast⟩ :=
      (Cryptopals.SchoofFrobeniusPoint.frobenius_fixed_iff_zmod_cast
        p r).mp fixed
    refine ⟨base, ?_⟩
    apply (ZMod.castHom (m := p) dvd_rfl K).injective
    rw [map_pow, cast]
    exact square.symm

theorem frobenius_root_permutation_sign_square_iff
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (roots : Fin 4 → K) (σ : Equiv.Perm (Fin 4))
    (permutes : ∀ i, roots (σ i) = roots i ^ p)
    (d : ZMod p)
    (vandermonde_ne : (Matrix.vandermonde roots).det ≠ 0)
    (discriminant : (Matrix.vandermonde roots).det ^ 2 =
      (ZMod.castHom (m := p) dvd_rfl K) d) :
    IsSquare d ↔ (σ.sign : K) = 1 := by
  have eigen :=
    Cryptopals.SchoofFrobeniusVandermonde.frobenius_root_permutation_det
      p roots σ permutes
  rw [base_square_iff_frobenius_fixed_square_root (K := K) p d]
  exact (frobenius_eigenvalue_one_iff_fixed_square_root
    p (Matrix.vandermonde roots).det
      ((ZMod.castHom (m := p) dvd_rfl K) d)
      (σ.sign : K) vandermonde_ne discriminant eigen).symm

theorem psi3_scaled_root_permutation_sign_square_iff
    (p : ℕ) [Fact p.Prime]
    {K : Type*} [Field K] [CharP K p]
    (roots : Fin 4 → K) (σ : Equiv.Perm (Fin 4))
    (permutes : ∀ i, roots (σ i) = roots i ^ p)
    (d : ZMod p) (three : (3 : K) ≠ 0)
    (vandermonde_ne : (Matrix.vandermonde roots).det ≠ 0)
    (discriminant : (3 : K) ^ 6 *
      (Matrix.vandermonde roots).det ^ 2 =
        (ZMod.castHom (m := p) dvd_rfl K) d) :
    IsSquare d ↔ (σ.sign : K) = 1 := by
  let v : K := 3 ^ 3 * (Matrix.vandermonde roots).det
  have v_ne : v ≠ 0 :=
    mul_ne_zero (pow_ne_zero 3 three) vandermonde_ne
  have v_square : v ^ 2 =
      (ZMod.castHom (m := p) dvd_rfl K) d := by
    calc
      v ^ 2 = (3 : K) ^ 6 * (Matrix.vandermonde roots).det ^ 2 := by
        dsimp [v]
        ring
      _ = _ := discriminant
  have scale_fixed : ((3 : K) ^ 3) ^ p = (3 : K) ^ 3 := by
    calc
      ((3 : K) ^ 3) ^ p = (frobenius K p) ((3 : K) ^ 3) := rfl
      _ = ((frobenius K p) (3 : K)) ^ 3 := map_pow _ _ _
      _ = (3 : K) ^ 3 := by
        rw [show (frobenius K p) (3 : K) = 3 from map_natCast _ 3]
  have eigen :=
    Cryptopals.SchoofFrobeniusVandermonde.frobenius_root_permutation_det
      p roots σ permutes
  have v_eigen : v ^ p = (σ.sign : K) * v := by
    dsimp [v]
    rw [mul_pow, scale_fixed, eigen]
    ring
  rw [base_square_iff_frobenius_fixed_square_root (K := K) p d]
  exact (frobenius_eigenvalue_one_iff_fixed_square_root
    p v ((ZMod.castHom (m := p) dvd_rfl K) d)
      (σ.sign : K) v_ne v_square v_eigen).symm

/-- For the actual four geometric psi_3 roots, the Frobenius permutation
    is even exactly in residue characteristic 1 modulo 3. -/
theorem exists_actual_psi3_frobenius_sign_law
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K]
    [Algebra (ZMod p) K] [CharP K p] :
    ∃ x y z : K, ∃ σ : Equiv.Perm (Fin 4),
      (shortCurve (a : K) (b : K)).preΨ (3 : ℤ) =
        C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
          (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)) ∧
      (Matrix.vandermonde ![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]).det ≠ 0 ∧
      (∀ i, (![x, y, z,
        Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]
          (σ i)) =
        (![x, y, z,
          Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z] i) ^ p) ∧
      ((σ.sign : K) = 1 ↔ p % 3 = 1) := by
  have castNonzero (n : ℕ) (base : (n : ZMod p) ≠ 0) :
      (n : K) ≠ 0 := by
    intro zero
    apply base
    apply (ZMod.castHom (m := p) dvd_rfl K).injective
    calc
      (ZMod.castHom (m := p) dvd_rfl K) (n : ZMod p) =
          (n : K) := map_natCast _ n
      _ = 0 := zero
      _ = (ZMod.castHom (m := p) dvd_rfl K) 0 := (map_zero _).symm
  have twoK : (2 : K) ≠ 0 :=
    castNonzero 2 (ZMod.prime_ne_zero p 2 (by omega))
  have threeK : (3 : K) ≠ 0 :=
    castNonzero 3 (Cryptopals.SchoofPsi3Initial.three_nonzero p large)
  have castNonsing :
      (ZMod.castHom (m := p) dvd_rfl K)
        (4 * (a : ZMod p) ^ 3 + 27 * (b : ZMod p) ^ 2) =
        4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 := by
    simp only [map_add, map_mul, map_pow, map_intCast]
    rw [show (ZMod.castHom (m := p) dvd_rfl K) (4 : ZMod p) = 4
        from map_natCast _ 4,
      show (ZMod.castHom (m := p) dvd_rfl K) (27 : ZMod p) = 27
        from map_natCast _ 27]
  have nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0 := by
    intro zero
    apply nonsingular
    apply (ZMod.castHom (m := p) dvd_rfl K).injective
    rw [castNonsing, map_zero]
    exact zero
  obtain ⟨x, y, z, factor, vandermonde_ne⟩ :=
    Cryptopals.SchoofPsi3RootDiscriminant.shortCurve_psi3_distinct_root_factorization
      (a : K) (b : K) twoK threeK nonsingularK
  have hostFactor : hostPsi3 (a : K) (b : K) =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)) := by
    simpa only [WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical]
      using factor
  have card := hostPsi3_rootSet_card_four
    p a b large nonsingular (K := K)
  obtain ⟨σ, permutes⟩ :=
    exists_actual_root_index_perm p a b threeK card x y z
      hostFactor vandermonde_ne
  let roots : Fin 4 → K := ![x, y, z,
    Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z]
  let d : ZMod p :=
    ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (3 : ℤ)).discr
  have discr : (3 : K) ^ 6 * (Matrix.vandermonde roots).det ^ 2 =
      (ZMod.castHom (m := p) dvd_rfl K) d := by
    have rootDiscr :=
      Cryptopals.SchoofPsi3RootDiscriminant.shortCurve_psi3_discr_of_factorization
        (a : K) (b : K) x y z threeK factor
    have castDiscr := psi3_discriminant_base_change p large a b (K := K)
    exact rootDiscr.symm.trans castDiscr.symm
  have squareSign := psi3_scaled_root_permutation_sign_square_iff
    p roots σ permutes d threeK vandermonde_ne discr
  have squareMod :=
    Cryptopals.SchoofPsi3DiscriminantResidue.shortCurve_psi3_discr_square_iff_mod_three_one
      p large (a : ZMod p) (b : ZMod p) nonsingular
  exact ⟨x, y, z, σ, factor, vandermonde_ne, permutes,
    squareSign.symm.trans squareMod⟩

end Cryptopals.SchoofPsi3RootFrobenius
