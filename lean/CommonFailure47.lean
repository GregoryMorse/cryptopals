import FiniteCommonFailure
import PaddingRotationBudget47

set_option autoImplicit false
set_option Elab.async false

/-! A common event in the original sample space, simultaneously for
    every payload byte and every permitted budget. -/
namespace Cryptopals.CommonFailure47

open PaddingInitialRotation47 FiniteCommonFailure

abbrev Setting := Fin 256 × Fin (2 ^ 31 + 1)

def fails (w : Sample) (setting : Setting) : Prop :=
  entryThenMissing (block setting.1 w) setting.2.val

/-- Among all low digits, at most one admits any payload that
    produces a multiple of the specified large divisor. -/
noncomputable def exceptional (mid : Bytes 16) (d : Nat) : Finset (Fin 255) := by
  classical
  exact Finset.univ.filter fun low => ∃ a : Fin 256, d ∣ block a (highBytes, mid, low)

theorem at_most_one (mid : Bytes 16) (d : Nat) (large : 2 ^ 24 ≤ d) :
    (exceptional mid d).card ≤ 1 := by
  classical
  have ordered (i j : Fin 255) (hi : i ∈ exceptional mid d)
      (hj : j ∈ exceptional mid d) (lt : i < j) : False := by
    obtain ⟨a, ha⟩ := (Finset.mem_filter.mp hi).2
    obtain ⟨b', hb⟩ := (Finset.mem_filter.mp hj).2
    have div := Nat.dvd_sub hb ha
    have pos : 0 < block b' (highBytes, mid, j) - block a (highBytes, mid, i) := by
      dsimp only [block]
      omega
    have ge := Nat.le_of_dvd pos div
    dsimp only [block] at ge
    omega
  apply Finset.card_le_one.mpr
  intro i hi j hj
  exact le_antisymm (le_of_not_gt (ordered j i hj hi)) (le_of_not_gt (ordered i j hi hj))

noncomputable def regular (mid : Bytes 16) : Finset (Fin 255) :=
  Finset.univ \ (exceptional mid p ∪ exceptional mid q)

theorem regular_count (mid : Bytes 16) : 253 ≤ (regular mid).card := by
  have hp := at_most_one mid p (by decide)
  have hq := at_most_one mid q (by decide)
  have union := Finset.card_union_le (exceptional mid p) (exceptional mid q)
  have total : (regular mid).card + (exceptional mid p ∪ exceptional mid q).card = 255 := by
    unfold regular
    rw [Finset.card_sdiff_add_card_eq_card (Finset.subset_univ _),
      Finset.card_univ, Fintype.card_fin]
  omega

theorem regular_fails (mid : Bytes 16) (low : Fin 255) (h : low ∈ regular mid)
    (setting : Setting) : fails (highBytes, mid, low) setting := by
  classical
  have kept := (Finset.mem_sdiff.mp h).2
  have avoid (d : Nat) (hd : low ∉ exceptional mid d) :
      ¬d ∣ block setting.1 (highBytes, mid, low) :=
    fun div => hd (Finset.mem_filter.mpr ⟨Finset.mem_univ _, setting.1, div⟩)
  have unit : Nat.Coprime (block setting.1 (highBytes, mid, low)) n := by
    rw [n, Nat.coprime_mul_iff_right]
    constructor
    · rw [Nat.coprime_comm]
      exact of_not_not fun h' => avoid p (fun hx => kept (Finset.mem_union.mpr (Or.inl hx)))
        (PaddingRotationPrimes47.primeP.dvd_iff_not_coprime.mpr h')
    · rw [Nat.coprime_comm]
      exact of_not_not fun h' => avoid q (fun hx => kept (Finset.mem_union.mpr (Or.inr hx)))
        (PaddingRotationPrimes47.primeQ.dvd_iff_not_coprime.mpr h')
  exact entry_then_missing _ _ (Nat.le_of_lt_succ setting.2.isLt) unit
    (high_bytes_in_range _ _ _)

theorem common_count :
    255 ^ 16 * 253 ≤ (common Finset.univ fails).card := by
  have count := common_fibre_lower fails (fun w : Sample => w.2.1)
    regular (fun mid low => (highBytes, mid, low)) 253 regular_count
    (fun _ _ _ eq => congrArg (fun w : Sample => w.2.2) eq)
    (fun _ _ => rfl)
    regular_fails
  rw [show Fintype.card (Bytes 16) = 255 ^ 16 from by
    simp only [Bytes, Fintype.card_fun, Fintype.card_fin]] at count
  exact count

theorem simultaneous : (Finset.univ : Finset Sample).card <
    (common Finset.univ fails).card * 2 ^ 88 := by
  apply lt_of_lt_of_le _ (Nat.mul_le_mul_right (2 ^ 88) common_count)
  simp only [Finset.card_univ, Sample, Bytes, Fintype.card_prod,
    Fintype.card_fun, Fintype.card_fin]
  decide

theorem repeated {Ω : Type*} {samples : Finset Ω} {input : Ω → Sample}
    (law : UniformMarginal samples Finset.univ input) (schedule : Ω → List Setting) :
    samples.card < (selected samples (fun ω (choices : List Setting) =>
      ∀ b' ∈ choices, fails (input ω) b') schedule).card * 2 ^ 88 :=
  repeated_lower law fails schedule _ simultaneous

end Cryptopals.CommonFailure47
