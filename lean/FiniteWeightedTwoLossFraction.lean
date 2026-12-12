import FiniteTwoLossFraction

set_option autoImplicit false
set_option Elab.async false

/-! Lift the two-loss cardinal inequality to a finite family of
equally weighted accepted labels with individually bounded good masses. -/
namespace Cryptopals.FiniteWeightedTwoLossFraction

open Cryptopals.FiniteTwoLossFraction

theorem weighted_good_count
    {Key : Type*} [Fintype Key] [DecidableEq Key]
    (bad : Finset Key)
    (tables rejected weight worldTotal : Nat)
    (goodWorlds : Key → Nat)
    (keyPositive : 0 < Fintype.card Key)
    (keyRoom : 8194 * bad.card ≤ Fintype.card Key)
    (tableRoom : 8194 * rejected ≤ tables)
    (weightCount : tables - rejected =
      Fintype.card Key * weight)
    (goodLower : ∀ key ∉ bad,
      worldTotal ≤ 4096 * goodWorlds key) :
    tables * worldTotal ≤
      4097 * (∑ key ∈
        (Finset.univ : Finset Key).filter (fun key => key ∉ bad),
          weight * goodWorlds key) := by
  classical
  let fresh := (Finset.univ : Finset Key).filter
    (fun key => key ∉ bad)
  have freshEq : fresh = Finset.univ \ bad := by
    ext key
    simp [fresh]
  have freshCard : fresh.card = Fintype.card Key - bad.card := by
    rw [freshEq, Finset.card_sdiff_of_subset
      (Finset.subset_univ bad), Finset.card_univ]
  have ideal : 4096 ≤ 4096 * 1 := by omega
  have twoLoss := two_losses_fit_4097
    (Fintype.card Key) tables bad.card rejected 4096 1
    keyRoom tableRoom ideal
  have fraction : tables * 4096 ≤
      4097 * (fresh.card * weight) := by
    rw [freshCard]
    rw [weightCount] at twoLoss
    have normalized :
        Fintype.card Key * (tables * 4096) ≤
          Fintype.card Key *
            (4097 * ((Fintype.card Key - bad.card) * weight)) := by
      calc
        Fintype.card Key * (tables * 4096) =
            Fintype.card Key * tables * 4096 := by ring
        _ ≤ 4097 * ((Fintype.card Key - bad.card) *
            (Fintype.card Key * weight)) := by
              simpa only [mul_one] using twoLoss
        _ = Fintype.card Key *
            (4097 * ((Fintype.card Key - bad.card) * weight)) := by ring
    exact le_of_mul_le_mul_left normalized keyPositive
  have perSum : fresh.card * worldTotal ≤
      4096 * (∑ key ∈ fresh, goodWorlds key) := by
    calc
      fresh.card * worldTotal =
          ∑ key ∈ fresh, worldTotal := by simp [mul_comm]
      _ ≤ ∑ key ∈ fresh, 4096 * goodWorlds key := by
        apply Finset.sum_le_sum
        intro key inFresh
        exact goodLower key ((Finset.mem_filter.mp inFresh).2)
      _ = 4096 * (∑ key ∈ fresh, goodWorlds key) := by
        rw [Finset.mul_sum]
  have scaled :
      4096 * (tables * worldTotal) ≤
        4096 * (4097 * weight *
          (∑ key ∈ fresh, goodWorlds key)) := by
    calc
      4096 * (tables * worldTotal) =
          (tables * 4096) * worldTotal := by ring
      _ ≤ (4097 * (fresh.card * weight)) * worldTotal :=
        Nat.mul_le_mul_right _ fraction
      _ = (4097 * weight) * (fresh.card * worldTotal) := by ring
      _ ≤ (4097 * weight) *
          (4096 * (∑ key ∈ fresh, goodWorlds key)) :=
        Nat.mul_le_mul_left _ perSum
      _ = 4096 * (4097 * weight *
          (∑ key ∈ fresh, goodWorlds key)) := by ring
  have result : tables * worldTotal ≤
      4097 * weight * (∑ key ∈ fresh, goodWorlds key) := by
    omega
  simpa only [fresh, Finset.mul_sum, mul_assoc] using result

end Cryptopals.FiniteWeightedTwoLossFraction
