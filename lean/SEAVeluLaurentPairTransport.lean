import SEAVeluPairLocalExpansion
import Mathlib.RingTheory.LaurentSeries

set_option autoImplicit false

/-! Relate the pair expansion's power-series denominator to the actual
source abscissa in a Laurent field. This is the algebraic normalization
needed to transport the finite Vélu rational sum. -/
namespace Cryptopals.SEAVeluLaurentPairTransport

open PowerSeries SEAVeluPairLocalExpansion

theorem parameter_mul_inverse
    {F : Type*} [Field F] :
    (HahnSeries.single 1 (1 : F) : LaurentSeries F) *
      HahnSeries.single (-1) 1 = 1 := by
  simp [HahnSeries.single_mul_single]

theorem denominator_inverse_laurent
    {F : Type*} [Field F] (U : PowerSeries F) (u : F)
    (zero : coeff 0 U = 1) :
    (((denominator U u)⁻¹ : PowerSeries F) : LaurentSeries F) =
      (denominator U u : LaurentSeries F)⁻¹ := by
  have hc : constantCoeff U = 1 := by
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using zero
  have hd : constantCoeff (denominator U u) = 1 := by
    simp [denominator, hc]
  have hunit : constantCoeff (denominator U u) ≠ 0 := by
    rw [hd]
    exact one_ne_zero
  have mapped := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel (denominator U u) hunit)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at mapped
  exact eq_inv_of_mul_eq_one_right mapped

private theorem rational_pair_field
    {F : Type*} [Field F] (t inverse U D g h : F)
    (cancel : t * inverse = 1) :
    t * (inverse * U + g / (inverse * D) +
        h / (inverse * D) ^ 2) =
      U + g * t ^ 2 / D + h * t ^ 3 / D ^ 2 := by
  have hi : inverse⁻¹ = t := inv_eq_of_mul_eq_one_left cancel
  simp only [div_eq_mul_inv, ← inv_pow, mul_inv_rev, hi]
  calc
    t * (inverse * U + g * (D⁻¹ * t) +
        h * (D⁻¹ * t) ^ 2) =
      (t * inverse) * U + g * t ^ 2 * D⁻¹ +
        h * t ^ 3 * (D⁻¹) ^ 2 := by ring
    _ = U + g * t ^ 2 * D⁻¹ + h * t ^ 3 * (D⁻¹) ^ 2 := by
      rw [cancel]
      ring

theorem local_denominator_laurent
    {F : Type*} [Field F] (U : PowerSeries F) (u : F) :
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    inverse * (U : LaurentSeries F) - HahnSeries.C u =
      inverse * (denominator U u : LaurentSeries F) := by
  dsimp only
  have ht :
      (HahnSeries.single (-1) (1 : F) : LaurentSeries F) *
        HahnSeries.single 1 1 = 1 := by
    simp [HahnSeries.single_mul_single]
  rw [denominator, PowerSeries.coe_sub,
    PowerSeries.coe_mul, PowerSeries.coe_C,
    PowerSeries.coe_X]
  calc
    HahnSeries.single (-1) (1 : F) * (U : LaurentSeries F) -
        HahnSeries.C u =
      HahnSeries.single (-1) 1 * (U : LaurentSeries F) -
        (HahnSeries.single (-1) 1 * HahnSeries.single 1 1) *
          HahnSeries.C u := by rw [ht]; ring
    _ = _ := by ring

/-- The genuine rational correction for one opposite-point pair becomes
the power-series correction after multiplication by the local parameter.
This is an exact equality in the Laurent field, not a truncated claim. -/
theorem rational_pair_eq_local_series
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) :
    let t : LaurentSeries F := HahnSeries.single 1 1
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    let sourceX := inverse * (U : LaurentSeries F)
    t * (sourceX +
      HahnSeries.C (2 * (3 * u ^ 2 + a)) /
        (sourceX - HahnSeries.C u) +
      HahnSeries.C (4 * (u ^ 3 + a * u + b)) /
        (sourceX - HahnSeries.C u) ^ 2) =
      (pairNormalizedX a b u U : LaurentSeries F) := by
  dsimp only
  let t : LaurentSeries F := HahnSeries.single 1 1
  let inverse : LaurentSeries F := HahnSeries.single (-1) 1
  let D : LaurentSeries F := (denominator U u : LaurentSeries F)
  let G : LaurentSeries F := HahnSeries.C (2 * (3 * u ^ 2 + a))
  let H : LaurentSeries F := HahnSeries.C (4 * (u ^ 3 + a * u + b))
  have hD : inverse * (U : LaurentSeries F) - HahnSeries.C u =
      inverse * D := local_denominator_laurent U u
  have hcancel : t * inverse = 1 := parameter_mul_inverse
  have hfield := rational_pair_field t inverse (U : LaurentSeries F)
    D G H hcancel
  have hcoeInv := denominator_inverse_laurent U u zero
  change t * (inverse * (U : LaurentSeries F) + G /
    (inverse * (U : LaurentSeries F) - HahnSeries.C u) +
    H / (inverse * (U : LaurentSeries F) - HahnSeries.C u) ^ 2) = _
  rw [hD]
  rw [hfield]
  change (U : LaurentSeries F) + G * t ^ 2 / D + H * t ^ 3 / D ^ 2 =
    (pairNormalizedX a b u U : LaurentSeries F)
  rw [pairNormalizedX]
  simp only [PowerSeries.coe_add, PowerSeries.coe_mul,
    PowerSeries.coe_pow, PowerSeries.coe_C, PowerSeries.coe_X,
    hcoeInv]
  dsimp only [G, H, t, D]
  simp only [div_eq_mul_inv, ← inv_pow]

noncomputable def pairRationalCorrection
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F) :
    LaurentSeries F :=
  let sourceX := HahnSeries.single (-1) (1 : F) * (U : LaurentSeries F)
  HahnSeries.C (2 * (3 * u ^ 2 + a)) /
      (sourceX - HahnSeries.C u) +
    HahnSeries.C (4 * (u ^ 3 + a * u + b)) /
      (sourceX - HahnSeries.C u) ^ 2

theorem rational_pair_correction_eq_local
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) :
    (HahnSeries.single 1 (1 : F) : LaurentSeries F) *
      pairRationalCorrection a b u U =
        ((pairNormalizedX a b u U - U : PowerSeries F) : LaurentSeries F) := by
  let t : LaurentSeries F := HahnSeries.single 1 1
  let inverse : LaurentSeries F := HahnSeries.single (-1) 1
  let sourceX := inverse * (U : LaurentSeries F)
  have hsource : t * sourceX = (U : LaurentSeries F) := by
    calc
      t * sourceX = (t * inverse) * (U : LaurentSeries F) := by
        dsimp only [sourceX]
        ring
      _ = _ := by rw [parameter_mul_inverse]; ring
  have hpair := rational_pair_eq_local_series a b u U zero
  have hpair' : t * (sourceX + pairRationalCorrection a b u U) =
      (pairNormalizedX a b u U : LaurentSeries F) := by
    simpa only [pairRationalCorrection, add_assoc] using hpair
  change t * pairRationalCorrection a b u U = _
  calc
    t * pairRationalCorrection a b u U =
        t * (sourceX + pairRationalCorrection a b u U) -
          t * sourceX := by ring
    _ = (pairNormalizedX a b u U : LaurentSeries F) -
          (U : LaurentSeries F) := by rw [hpair', hsource]
    _ = _ := (PowerSeries.coe_sub _ _).symm

/-- The exact finite rational Vélu sum in the Laurent field. -/
noncomputable def rationalVeluX
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F) :
    List F → LaurentSeries F
  | [] => HahnSeries.single (-1) 1 * (U : LaurentSeries F)
  | u :: rest => pairRationalCorrection a b u U +
      rationalVeluX a b U rest

theorem rational_velu_x_eq_local_series
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (zero : coeff 0 U = 1) (roots : List F) :
    (HahnSeries.single 1 (1 : F) : LaurentSeries F) *
      rationalVeluX a b U roots =
        (normalizedVeluX a b U roots : LaurentSeries F) := by
  induction roots with
  | nil =>
      simp only [rationalVeluX, normalizedVeluX]
      calc
        HahnSeries.single 1 (1 : F) *
            (HahnSeries.single (-1) 1 * (U : LaurentSeries F)) =
          (HahnSeries.single 1 (1 : F) *
            HahnSeries.single (-1) 1) * (U : LaurentSeries F) := by ring
        _ = _ := by rw [parameter_mul_inverse]; ring
  | cons u rest ih =>
      simp only [rationalVeluX, normalizedVeluX, mul_add,
        rational_pair_correction_eq_local a b u U zero, ih,
        PowerSeries.coe_add, PowerSeries.coe_sub]

theorem rational_velu_x_list_sum
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (roots : List F) :
    rationalVeluX a b U roots =
      HahnSeries.single (-1) 1 * (U : LaurentSeries F) +
        (roots.map fun u => pairRationalCorrection a b u U).sum := by
  induction roots with
  | nil => simp [rationalVeluX]
  | cons u rest ih =>
      simp only [rationalVeluX, List.map_cons, List.sum_cons, ih]
      abel

theorem rational_velu_x_finset_sum
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (d : ℕ) (roots : Fin d → F) :
    rationalVeluX a b U
        ((Finset.univ.toList : List (Fin d)).map roots) =
      HahnSeries.single (-1) 1 * (U : LaurentSeries F) +
        ∑ i : Fin d, pairRationalCorrection a b (roots i) U := by
  rw [rational_velu_x_list_sum, List.map_map]
  exact congrArg (fun x : LaurentSeries F =>
    HahnSeries.single (-1) 1 * (U : LaurentSeries F) + x)
    (Finset.sum_map_toList Finset.univ
      (fun i : Fin d => pairRationalCorrection a b (roots i) U))

end Cryptopals.SEAVeluLaurentPairTransport
