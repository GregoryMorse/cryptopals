import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Average a per-fresh-key success bound after discarding all keys whose
candidate inputs collide with the prior history. The 4097 slack absorbs
the certified collision count. -/
namespace Cryptopals.Fault66FreshKeyMixture

theorem fresh_key_average_at_least_one_in_4097
    {Key : Type*} [Fintype Key] [DecidableEq Key]
    (bad : Finset Key)
    (room : 4097 * bad.card ≤ Fintype.card Key)
    (positive : 0 < Fintype.card Key)
    (mass : Key → ℚ)
    (freshLower : ∀ key, key ∉ bad → (1 : ℚ) / 4096 ≤ mass key) :
    (1 : ℚ) / 4097 ≤
      (∑ key ∈ (Finset.univ : Finset Key).filter
        (fun key => key ∉ bad), mass key) / Fintype.card Key := by
  classical
  let fresh : Finset Key :=
    (Finset.univ : Finset Key).filter (fun key => key ∉ bad)
  have partition : bad.card + fresh.card = Fintype.card Key := by
    have h := Finset.card_filter_add_card_filter_not
      (s := (Finset.univ : Finset Key)) (fun key => key ∈ bad)
    have badSet : (Finset.univ : Finset Key).filter
        (fun key => key ∈ bad) = bad := by
      ext key
      simp
    rw [badSet] at h
    simpa only [fresh, Finset.card_univ] using h
  have freshRoom : 4096 * Fintype.card Key ≤
      4097 * fresh.card := by omega
  have roomQ : (Fintype.card Key : ℚ) / 4097 ≤
      (fresh.card : ℚ) / 4096 := by
    apply (div_le_div_iff₀ (by norm_num : (0 : ℚ) < 4097)
      (by norm_num : (0 : ℚ) < 4096)).2
    have freshRoom' : Fintype.card Key * 4096 ≤
        fresh.card * 4097 := by simpa only [mul_comm] using freshRoom
    exact_mod_cast freshRoom'
  have sumLower : (fresh.card : ℚ) / 4096 ≤
      ∑ key ∈ fresh, mass key := by
    calc
      (fresh.card : ℚ) / 4096 =
          ∑ _key ∈ fresh, (1 : ℚ) / 4096 := by
        simp [div_eq_mul_inv]
      _ ≤ ∑ key ∈ fresh, mass key := by
        apply Finset.sum_le_sum
        intro key member
        exact freshLower key (Finset.mem_filter.mp member).2
  have keyPositive : (0 : ℚ) < Fintype.card Key := by
    exact_mod_cast positive
  have scaled := (div_le_iff₀ (by norm_num : (0 : ℚ) < 4097)).1
    (roomQ.trans sumLower)
  change (1 : ℚ) / 4097 ≤
    (∑ key ∈ fresh, mass key) / Fintype.card Key
  apply (div_le_div_iff₀ (by norm_num : (0 : ℚ) < 4097)
    keyPositive).2
  simpa [mul_comm] using scaled

end Cryptopals.Fault66FreshKeyMixture
