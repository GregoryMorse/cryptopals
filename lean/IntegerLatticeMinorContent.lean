import IntegerLatticeLine

set_option autoImplicit false
set_option Elab.async false

/-! Each mixed minor maps an integer lattice onto a subgroup of the
integers. The generator of that subgroup is independent of the basis.
Lagrange's identity gives a bound using the component perpendicular
to the direction. -/
namespace Cryptopals.IntegerLatticeMinorContent

open scoped BigOperators
open IntegerLatticeRowOperations (lattice)
open IntegerLatticeLine (content content_dvd content_bezout primitiveVector lattice_line_iff)
open IntegerLatticeMinorGap (minor squareNorm minor_combination lattice_minor_divisible)
open LllIntegerCoordinates62 (integerCombination lattice_coordinates)
open LllReductionState62 (rationalize)

def minorContent {m n : Nat} (basis : Fin m → Fin n → Int) (line : Fin n → Int)
    (i j : Fin n) : Nat :=
  content fun row => minor line (basis row) i j

theorem minor_image_iff {m n : Nat} (basis : Fin m → Fin n → Int) (line : Fin n → Int)
    (i j : Fin n) (value : Int) :
    (minorContent basis line i j : Int) ∣ value ↔
      ∃ vector ∈ lattice basis, minor line vector i j = value := by
  constructor
  · rintro ⟨multiple, factored⟩
    obtain ⟨weights, bezout⟩ := content_bezout (fun row => minor line (basis row) i j)
    let coefficients : Fin m → Int := fun row => weights row * multiple
    refine ⟨integerCombination basis coefficients, (lattice_coordinates basis _).mpr ⟨_, rfl⟩, ?_⟩
    rw [minor_combination, factored, ← show _ = (minorContent basis line i j : Int) from bezout,
      Finset.sum_mul]
    apply Finset.sum_congr rfl
    intro row _
    dsimp [coefficients]
    ring
  · rintro ⟨vector, member, rfl⟩
    exact lattice_minor_divisible basis line vector _ member i j
      (fun row => content_dvd (fun r => minor line (basis r) i j) row)

theorem minor_content_dvd_of_lattice_le {m k n : Nat} (basis : Fin m → Fin n → Int)
    (other : Fin k → Fin n → Int) (included : lattice basis ≤ lattice other)
    (line : Fin n → Int) (i j : Fin n) :
    minorContent other line i j ∣ minorContent basis line i j := by
  rw [← Int.natCast_dvd_natCast]
  obtain ⟨vector, member, image⟩ := (minor_image_iff basis line i j _).mp (dvd_refl _)
  exact (minor_image_iff other line i j _).mpr ⟨vector, included member, image⟩

theorem minor_content_eq_of_lattice_eq {m k n : Nat} (basis : Fin m → Fin n → Int)
    (other : Fin k → Fin n → Int) (same : lattice basis = lattice other)
    (line : Fin n → Int) (i j : Fin n) :
    minorContent basis line i j = minorContent other line i j :=
  Nat.dvd_antisymm (minor_content_dvd_of_lattice_le other basis same.ge line i j)
    (minor_content_dvd_of_lattice_le basis other same.le line i j)

def gramDet {n : Nat} (line vector : Fin n → Int) : Int :=
  squareNorm line * squareNorm vector - (∑ i, line i * vector i) ^ 2

private theorem sum_pair_products {n : Nat} (a b : Fin n → Int) :
    (∑ i, ∑ j, a i * b j) = (∑ i, a i) * ∑ j, b j := by
  simp only [← Finset.mul_sum, Finset.sum_mul]

theorem twice_gram_det {n : Nat} (line vector : Fin n → Int) :
    2 * gramDet line vector = ∑ i, ∑ j, minor line vector i j ^ 2 := by
  have expand (i j : Fin n) : minor line vector i j ^ 2 =
      line i ^ 2 * vector j ^ 2 + vector i ^ 2 * line j ^ 2 -
        2 * ((line i * vector i) * (line j * vector j)) := by
    unfold minor
    ring
  simp only [expand, Finset.sum_sub_distrib, Finset.sum_add_distrib]
  have cross : (∑ i, ∑ j, 2 * ((line i * vector i) * (line j * vector j))) =
      2 * (∑ i, line i * vector i) ^ 2 := by
    calc
      _ = 2 * (∑ i, ∑ j, (line i * vector i) * (line j * vector j)) := by
        conv_rhs => rw [Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro i _
        rw [Finset.mul_sum]
      _ = _ := by rw [sum_pair_products, pow_two]
  rw [sum_pair_products, sum_pair_products, cross, gramDet, squareNorm, squareNorm]
  ring

theorem minor_square_le_gram_det {n : Nat} (line vector : Fin n → Int) (i j : Fin n) :
    minor line vector i j ^ 2 ≤ gramDet line vector := by
  have nonneg : 0 ≤ gramDet line vector := by
    have total : 0 ≤ 2 * gramDet line vector := by
      rw [twice_gram_det]
      exact Finset.sum_nonneg fun a _ => Finset.sum_nonneg fun b _ => sq_nonneg (minor line vector a b)
    omega
  by_cases different : i = j
  · subst j
    simpa only [minor, sub_self, zero_pow (by decide : (2 : Nat) ≠ 0)] using nonneg
  have one (a b : Fin n) :
      minor line vector a b ^ 2 ≤ ∑ c, minor line vector a c ^ 2 :=
    Finset.single_le_sum (fun c _ => sq_nonneg (minor line vector a c)) (Finset.mem_univ b)
  have pair := Finset.sum_le_sum_of_subset_of_nonneg
    (f := fun a => ∑ b, minor line vector a b ^ 2)
    (Finset.subset_univ ({i, j} : Finset (Fin n)))
    (fun a _ _ => Finset.sum_nonneg fun b _ => sq_nonneg (minor line vector a b))
  rw [Finset.sum_pair different, ← twice_gram_det] at pair
  have opposite : minor line vector j i = -minor line vector i j := by
    simp only [minor]
    ring
  have summed := (add_le_add (one i j) (one j i)).trans pair
  rw [opposite, neg_sq] at summed
  omega

theorem nonzero_minor_gram_bound {m n : Nat} (basis : Fin m → Fin n → Int) (line vector : Fin n → Int)
    (member : vector ∈ lattice basis) (i j : Fin n) (nonzero : minor line vector i j ≠ 0) :
    0 < minorContent basis line i j ∧ (minorContent basis line i j : Int) ^ 2 ≤ gramDet line vector := by
  have divides := (minor_image_iff basis line i j _).mpr ⟨vector, member, rfl⟩
  have positive : minorContent basis line i j ≠ 0 := by
    intro zero
    rw [zero, Nat.cast_zero, zero_dvd_iff] at divides
    exact nonzero divides
  have natDivides : minorContent basis line i j ∣ (minor line vector i j).natAbs := by
    rwa [← Int.dvd_natAbs, Int.natCast_dvd_natCast] at divides
  have bounded : (minorContent basis line i j : Int) ≤ |minor line vector i j| := by
    rw [← Int.natCast_natAbs]
    exact_mod_cast Nat.le_of_dvd (Int.natAbs_pos.mpr nonzero) natDivides
  have squares := pow_le_pow_left₀ (Int.natCast_nonneg _) bounded 2
  rw [sq_abs] at squares
  exact ⟨Nat.pos_of_ne_zero positive, squares.trans (minor_square_le_gram_det line vector i j)⟩

theorem below_minor_contents_on_line {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i))) (weights : Fin m → Int)
    (nonzero : integerCombination basis weights ≠ 0) (vector : Fin n → Int) (member : vector ∈ lattice basis)
    (below : ∀ i j, 0 < minorContent basis (integerCombination basis weights) i j →
      gramDet (integerCombination basis weights) vector <
        (minorContent basis (integerCombination basis weights) i j : Int) ^ 2) :
    ∃! multiple : Int, vector = multiple • primitiveVector basis weights := by
  apply (lattice_line_iff basis independent weights nonzero vector).mp
  refine ⟨member, ?_⟩
  intro i j
  by_contra different
  obtain ⟨positive, bound⟩ := nonzero_minor_gram_bound basis _ vector member i j different
  exact (not_lt_of_ge bound) (below i j positive)

end Cryptopals.IntegerLatticeMinorContent
