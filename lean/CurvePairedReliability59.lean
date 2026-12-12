import CurvePairedAdmission59

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 800000

/-! The default settings give a stronger bound than the engineering target.
    A single tape is reused to compare configurations on a fixed prime field.
    No independence across those comparisons is assumed. -/
namespace Cryptopals.CurvePairedReliability59

open CurveEntryPairedContract (Input DrawPair succeeds)
open CurveEntrySharedStreamContract (SharedStream streamDraws)
open CurvePairedAdmission59 (Admissible witness witness_valid success_iff simultaneous_iff)

variable {p rounds cap : Nat} [Fact (Nat.Prime p)]

/-- Count a wrong or absent result, or a violation of the combined work
    bound, on the finite space before a branch can discard its input. -/
def Reliable {Ω : Type} (success : Ω → Prop) (bits : Nat) : Prop :=
  Nat.card {ω : Ω // ¬ success ω} * 2 ^ bits ≤ Nat.card Ω

theorem monotone {Ω : Type} {ok : Ω → Prop} {bits fewer : Nat}
    (result : Reliable ok bits) (lower : fewer ≤ bits) : Reliable ok fewer :=
  (Nat.mul_le_mul_left _ (Nat.pow_le_pow_right (by decide : 0 < 2) lower)).trans result

theorem possible {Ω : Type} [Finite Ω] [Nonempty Ω] (ok : Ω → Prop)
    (bound : Reliable ok 128) : ∃ ω, ok ω := by
  by_contra absent
  have wrong : ∀ ω, ¬ ok ω := fun ω yes => absent ⟨ω, yes⟩
  let all : {ω : Ω // ¬ ok ω} ≃ Ω :=
    ⟨Subtype.val, fun ω => ⟨ω, wrong ω⟩, fun _ => rfl, fun _ => rfl⟩
  unfold Reliable at bound
  rw [Nat.card_congr all] at bound
  have strict := Nat.mul_lt_mul_of_pos_left (by decide : 1 < 2 ^ 128)
    (show 0 < Nat.card Ω from Nat.card_pos)
  rw [Nat.mul_one] at strict
  exact (not_lt_of_ge bound) strict

theorem all_if_everywhere {Ω : Type} (ok : Ω → Prop) (bits : Nat)
    (always : ∀ ω, ok ω) : Reliable ok bits := by
  have : IsEmpty {ω : Ω // ¬ ok ω} := ⟨fun ω => ω.2 (always ω.1)⟩
  simp [Reliable]

theorem table_bound (input : Input p) (admitted : Admissible input)
    (bits slack : Nat) (positive : 0 < rounds)
    (enough : rounds ≤ 2 ^ slack) (budget : bits + 1 + slack ≤ cap) :
    Reliable (succeeds input rounds cap) bits := by
  classical
  obtain ⟨left, right, matching⟩ := (CurvePairedAdmission59.guards_iff input).mp admitted
  let bad := CurveEntryPairedContract.badReports input rounds cap
  have same : ↥bad ≃ {bytes : DrawPair p rounds cap // ¬ succeeds input rounds cap bytes} :=
    Equiv.subtypeEquivRight fun bytes => by
      simp only [bad, CurveEntryPairedContract.badReports, Finset.mem_filter,
        Finset.mem_univ, true_and]
  unfold Reliable
  rw [← Nat.card_congr same, Nat.card_eq_fintype_card, Fintype.card_coe,
    Nat.card_eq_fintype_card]
  exact CurveEntryPairedContract.joint_order_bound input rounds cap bits slack
    positive enough budget left right matching

theorem stream_bound (input : Input p) (admitted : Admissible input)
    (bits slack : Nat) (positive : 0 < rounds)
    (enough : rounds ≤ 2 ^ slack) (budget : bits + 1 + slack ≤ cap) :
    Reliable (fun words : SharedStream p rounds cap =>
      succeeds input rounds cap (streamDraws p rounds cap words)) bits := by
  by_cases small : p < 2 ^ 64
  · exact all_if_everywhere _ _ (fun words =>
      (CurvePairedAdmission59.small_iff input _ positive small).mpr admitted)
  obtain ⟨left, right, matching⟩ := (CurvePairedAdmission59.guards_iff input).mp admitted
  exact CurveEntrySharedStreamContract.shared_order_and_work_bound input rounds cap bits slack
    (Nat.le_of_not_gt small) positive enough budget left right matching

/-- All valid input settings on one field share one failure event.
    This quantifies over the settings, without summing a probability
    bound over the curves or the possible matching budgets. -/
def AllSucceed (bytes : DrawPair p rounds cap) : Prop :=
  ∀ input : Input p, Admissible input → succeeds input rounds cap bytes

theorem all_eq_witness (large : 5 ≤ p) (positive : 0 < rounds) :
    (AllSucceed : DrawPair p rounds cap → Prop) = succeeds (witness p) rounds cap := by
  funext bytes
  apply propext
  exact (simultaneous_iff large positive bytes).trans
    ((success_iff (witness p) bytes positive).trans
      (and_iff_right (witness_valid large))).symm

theorem simultaneous_tables (large : 5 ≤ p) :
    Reliable (AllSucceed : DrawPair p 80 256 → Prop) 248 := by
  rw [all_eq_witness large (by decide : 0 < 80)]
  exact table_bound (witness p) (witness_valid large) 248 7 (by decide) (by decide) (by decide)

theorem simultaneous_stream (large : 5 ≤ p) :
    Reliable (fun words : SharedStream p 80 256 => AllSucceed (streamDraws p 80 256 words)) 248 := by
  rw [all_eq_witness large (by decide : 0 < 80)]
  exact stream_bound (witness p) (witness_valid large) 248 7 (by decide) (by decide) (by decide)

theorem tables_target_iff (input : Input p) :
    Reliable (succeeds input 80 256) 128 ↔ Admissible input := by
  constructor
  · intro bound
    obtain ⟨bytes, ok⟩ := possible _ bound
    exact CurvePairedAdmission59.necessary input bytes ok
  · intro valid
    exact monotone (table_bound input valid 248 7 (by decide) (by decide) (by decide)) (by decide)

theorem stream_target_iff (input : Input p) :
    Reliable (fun words : SharedStream p 80 256 =>
      succeeds input 80 256 (streamDraws p 80 256 words)) 128 ↔ Admissible input := by
  constructor
  · intro bound
    obtain ⟨words, ok⟩ := possible _ bound
    exact CurvePairedAdmission59.necessary input _ ok
  · intro valid
    exact monotone (stream_bound input valid 248 7 (by decide) (by decide) (by decide)) (by decide)

end Cryptopals.CurvePairedReliability59
