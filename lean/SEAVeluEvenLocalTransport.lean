import SEAVeluLaurentPairTransport
import SEAElkiesEvenLaurent

set_option autoImplicit false

/-! Transport each rational pair and its finite sum through `t ↦ z²`.
This generic bridge keeps the actual source-function-field endpoint small. -/
namespace Cryptopals.SEAVeluEvenLocalTransport

open SEAVeluLaurentPairTransport Cryptopals.SEAElkiesEvenLaurent

theorem even_pair_rational_correction
    {F : Type*} [Field F] (a b u : F) (U : PowerSeries F) :
    evenLaurent F (pairRationalCorrection a b u U) =
      let sourceX := evenLaurent F
        (HahnSeries.single (-1) 1 * (U : LaurentSeries F))
      HahnSeries.C (2 * (3 * u ^ 2 + a)) /
          (sourceX - HahnSeries.C u) +
        HahnSeries.C (4 * (u ^ 3 + a * u + b)) /
          (sourceX - HahnSeries.C u) ^ 2 := by
  have hconstant (c : F) :
      evenLaurent F (HahnSeries.C c) = HahnSeries.C c := by
    simpa only [LaurentSeries.algebraMap_apply] using
      (evenLaurent F).commutes c
  dsimp [pairRationalCorrection]
  simp only [map_add, map_div₀, map_sub, map_pow, hconstant]

private theorem pair_linear_constant
    {F : Type*} [Field F] (a u : F) :
    (HahnSeries.C (2 * (3 * u ^ 2 + a)) : LaurentSeries F) =
      2 * (3 * (HahnSeries.C u : LaurentSeries F) ^ 2 +
        HahnSeries.C a) := by
  simp only [map_mul, map_add, map_pow, map_ofNat]

private theorem pair_cubic_constant
    {F : Type*} [Field F] (a b u : F) :
    (HahnSeries.C (4 * (u ^ 3 + a * u + b)) : LaurentSeries F) =
      4 * ((HahnSeries.C u : LaurentSeries F) ^ 3 +
        HahnSeries.C a * HahnSeries.C u + HahnSeries.C b) := by
  simp only [map_mul, map_add, map_pow, map_ofNat]

theorem even_rational_velu_x_finset
    {F : Type*} [Field F] (a b : F) (U : PowerSeries F)
    (d : ℕ) (roots : Fin d → F) (Xz : LaurentSeries F)
    (source : Xz = evenLaurent F
      (HahnSeries.single (-1) 1 * (U : LaurentSeries F))) :
    evenLaurent F (rationalVeluX a b U
        ((Finset.univ.toList : List (Fin d)).map roots)) =
      Xz + ∑ i : Fin d,
        (2 * (3 * (HahnSeries.C (roots i) : LaurentSeries F) ^ 2 +
            HahnSeries.C a) / (Xz - HahnSeries.C (roots i)) +
          4 * ((HahnSeries.C (roots i) : LaurentSeries F) ^ 3 +
            HahnSeries.C a * HahnSeries.C (roots i) + HahnSeries.C b) /
            (Xz - HahnSeries.C (roots i)) ^ 2) := by
  rw [rational_velu_x_finset_sum, map_add, map_sum, ← source]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  have hi := even_pair_rational_correction a b (roots i) U
  rw [← source] at hi
  rw [pair_linear_constant, pair_cubic_constant] at hi
  exact hi

end Cryptopals.SEAVeluEvenLocalTransport
