import MD4C6ShieldSource55
import MD4Path55

set_option autoImplicit false

namespace Cryptopals.MD4PathBridge55

abbrev Block := Vector (BitVec 32) 16

theorem step0_eq_first1 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 0 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 1)[1] := by rfl

theorem step1_eq_first2 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 1 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 2)[1] := by rfl

theorem step2_eq_first3 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 2 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 3)[1] := by rfl

theorem step3_eq_first4 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 3 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[1] := by rfl

theorem step48_eq_initial_b (block : Block) :
    Cryptopals.MD4Path55.stepWord block 48 =
      Cryptopals.MD4.initial[1] := by rfl

theorem step0_eq_first4_a (block : Block) :
    Cryptopals.MD4Path55.stepWord block 0 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[0] := by
  have expanded := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 0
  have output := congrArg (fun state : Cryptopals.MD4.State => state[0]) expanded
  have first :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[0] =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 1)[1] := by
    simpa only [Cryptopals.MD4StateShift55.shift_four_first] using output
  exact (step0_eq_first1 block).trans first.symm

private theorem shift_four_second (state : Cryptopals.MD4.State)
    (first second third fourth : BitVec 32) :
    (Cryptopals.MD4StateShift55.shiftState
      (Cryptopals.MD4StateShift55.shiftState
        (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4StateShift55.shiftState state first) second) third)
      fourth)[3] = second := by rfl

private theorem shift_four_third (state : Cryptopals.MD4.State)
    (first second third fourth : BitVec 32) :
    (Cryptopals.MD4StateShift55.shiftState
      (Cryptopals.MD4StateShift55.shiftState
        (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4StateShift55.shiftState state first) second) third)
      fourth)[2] = third := by rfl

theorem step1_eq_first4_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 1 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[3] := by
  have expanded := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 0
  have output := congrArg (fun state : Cryptopals.MD4.State => state[3]) expanded
  have second :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[3] =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 2)[1] := by
    simpa only [shift_four_second] using output
  exact (step1_eq_first2 block).trans second.symm

theorem step2_eq_first4_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 2 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[2] := by
  have expanded := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 0
  have output := congrArg (fun state : Cryptopals.MD4.State => state[2]) expanded
  have third :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[2] =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 3)[1] := by
    simpa only [shift_four_third] using output
  exact (step2_eq_first3 block).trans third.symm

theorem step3_eq_first4_b (block : Block) :
    Cryptopals.MD4Path55.stepWord block 3 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4)[1] := by rfl

def earlyFirstConditions : List Cryptopals.MD4Path55.BitCondition :=
  Cryptopals.MD4Path55.firstConditions0.take 12

def earlyFirstSatisfied (block : Block) : Prop :=
  earlyFirstConditions.all (Cryptopals.MD4Path55.holds block) = true

theorem early_first_preserved_by_prefix4 (before after : Block)
    (same : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (prior : earlyFirstSatisfied before) : earlyFirstSatisfied after := by
  simpa [earlyFirstSatisfied, earlyFirstConditions,
    Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step48_eq_initial_b, same] using prior

theorem early_first_conditions_match_full_path_slice :
    (Cryptopals.MD4Path55.allConditions.take 12) =
      earlyFirstConditions := by rfl

theorem source_prepared_prefix_reaches_early_first_path (initial : Block) :
    earlyFirstSatisfied (Cryptopals.MD4NaitoPrefix55.preparedPrefix initial) := by
  let final := Cryptopals.MD4NaitoPrefix55.preparedPrefix initial
  have a1 := Cryptopals.MD4NaitoPrefix55.prepared_prefix_a1_output initial
  have d1 := Cryptopals.MD4NaitoPrefix55.prepared_prefix_d1_output initial
  have c1 := Cryptopals.MD4NaitoPrefix55.prepared_prefix_c1_output initial
  have b1 := Cryptopals.MD4NaitoPrefix55.prepared_prefix_b1_output initial
  have ha6 := Cryptopals.MD4NaitoPrefix55.a1_target_bit6
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial initial 1)[1] Cryptopals.MD4.initial[1]
  obtain ⟨hd6, hd7, hd10⟩ := Cryptopals.MD4NaitoPrefix55.d1_target_early_bits
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial (Cryptopals.MD4NaitoPrefix55.afterA1 initial) 2)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 1)[1]
  obtain ⟨hc6, hc7, hc10, hc25⟩ :=
    Cryptopals.MD4NaitoPrefix55.c1_target_early_bits
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial (Cryptopals.MD4NaitoPrefix55.afterD1 initial) 3)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 2)[1]
  obtain ⟨hb6, hb7, hb10, hb25⟩ :=
    Cryptopals.MD4NaitoPrefix55.b1_target_early_bits
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial (Cryptopals.MD4NaitoPrefix55.afterC1 initial) 4)[1]
  have a6 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 1)[1].getLsbD 6 =
        Cryptopals.MD4.initial[1].getLsbD 6 := by rw [a1]; exact ha6
  have d6 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 2)[1].getLsbD 6 = false := by rw [d1]; exact hd6
  have d7 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 2)[1].getLsbD 7 =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial final 1)[1].getLsbD 7 := by rw [d1]; exact hd7
  have d10 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 2)[1].getLsbD 10 =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial final 1)[1].getLsbD 10 := by rw [d1]; exact hd10
  have c6 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 3)[1].getLsbD 6 = true := by rw [c1]; exact hc6
  have c7 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 3)[1].getLsbD 7 = true := by rw [c1]; exact hc7
  have c10 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 3)[1].getLsbD 10 = false := by rw [c1]; exact hc10
  have c25 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 3)[1].getLsbD 25 =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial final 2)[1].getLsbD 25 := by rw [c1]; exact hc25
  have b6 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 4)[1].getLsbD 6 = true := by rw [b1]; exact hb6
  have b7 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 4)[1].getLsbD 7 = false := by rw [b1]; exact hb7
  have b10 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 4)[1].getLsbD 10 = false := by rw [b1]; exact hb10
  have b25 :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial final 4)[1].getLsbD 25 = false := by rw [b1]; exact hb25
  simp [earlyFirstSatisfied, earlyFirstConditions,
    Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.holds,
    step0_eq_first1, step1_eq_first2,
    step2_eq_first3, step3_eq_first4, step48_eq_initial_b]
  exact ⟨a6, d6, d7, d10, c6, c7, c10, c25, b6, b7, b10, b25⟩

private theorem force_later_preserves_first_four (block : Block)
    (step : Fin 16) (later : 4 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 4 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 4 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 4 (by omega)

private theorem first_eight_preserves_first_four (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 4 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
  unfold Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
  rw [force_later_preserves_first_four _ ⟨7, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterC2
  rw [force_later_preserves_first_four _ ⟨6, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterD2
  rw [force_later_preserves_first_four _ ⟨5, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterA2
  rw [force_later_preserves_first_four _ ⟨4, by decide⟩ (by decide)]

private theorem first_ten_preserves_first_four (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 4 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_four _ ⟨9, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddle55.afterA3
  rw [force_later_preserves_first_four _ ⟨8, by decide⟩ (by decide)]
  exact first_eight_preserves_first_four block

private theorem first_thirteen_preserves_first_four (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 4 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_four _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_four _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_four _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_four block

theorem first_round_source_preserves_first_four (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 4 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4NaitoPrefix55.preparedPrefix block) 4 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_four _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_four _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_four _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_four block

theorem source_first_round_reaches_early_first_path (initial : Block) :
    earlyFirstSatisfied
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial) := by
  exact early_first_preserved_by_prefix4 _ _
    (first_round_source_preserves_first_four initial)
    (source_prepared_prefix_reaches_early_first_path initial)

theorem a2_target_first_path (raw b1 : BitVec 32) :
    (Cryptopals.MD4FirstLowGuards55.a2Target raw b1).getLsbD 7 = true ∧
    (Cryptopals.MD4FirstLowGuards55.a2Target raw b1).getLsbD 10 = true ∧
    (Cryptopals.MD4FirstLowGuards55.a2Target raw b1).getLsbD 25 = false ∧
    (Cryptopals.MD4FirstLowGuards55.a2Target raw b1).getLsbD 13 =
      b1.getLsbD 13 := by
  simp [Cryptopals.MD4FirstLowGuards55.a2Target,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step4_eq_first5 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 4 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 5)[1] := by rfl

theorem first_sixteen_decompose :
    Cryptopals.MD4Path55.firstConditions0 = earlyFirstConditions ++ [
      ⟨4, 7, false, 49, 0⟩, ⟨4, 10, false, 49, 0⟩,
      ⟨4, 25, true, 49, 0⟩, ⟨4, 13, true, 3, 13⟩] := by rfl

theorem source_after_a2_reaches_first_sixteen (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstLowGuards55.afterA2 initial)) = true := by
  let before := Cryptopals.MD4NaitoPrefix55.preparedPrefix initial
  let after := Cryptopals.MD4FirstLowGuards55.afterA2 initial
  have same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterA2
    exact force_later_preserves_first_four _ ⟨4, by decide⟩ (by decide) _
  have early : earlyFirstSatisfied after :=
    early_first_preserved_by_prefix4 before after same4
      (source_prepared_prefix_reaches_early_first_path initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5)[1] =
      Cryptopals.MD4FirstLowGuards55.a2Target
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)[1]
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)[1] := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterA2
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨4, by decide⟩ _
  obtain ⟨t7, t10, t25, t13⟩ := a2_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 5)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 4)[1]
  have bit7 : (Cryptopals.MD4Path55.stepWord after 4).getLsbD 7 = true := by
    rw [step4_eq_first5, output]; exact t7
  have bit10 : (Cryptopals.MD4Path55.stepWord after 4).getLsbD 10 = true := by
    rw [step4_eq_first5, output]; exact t10
  have bit25 : (Cryptopals.MD4Path55.stepWord after 4).getLsbD 25 = false := by
    rw [step4_eq_first5, output]; exact t25
  have bit13 : (Cryptopals.MD4Path55.stepWord after 4).getLsbD 13 =
      (Cryptopals.MD4Path55.stepWord after 3).getLsbD 13 := by
    rw [step4_eq_first5, output, step3_eq_first4_b, same4]
    exact t13
  rw [first_sixteen_decompose, List.all_append]
  unfold earlyFirstSatisfied at early
  rw [early]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit7, bit10, bit25, bit13⟩

private theorem force_later_preserves_first_five (block : Block)
    (step : Fin 16) (later : 5 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 5 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 5 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 5 (by omega)

private theorem first_eight_preserves_first_five (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 5 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterA2 block) 5 := by
  unfold Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
  rw [force_later_preserves_first_five _ ⟨7, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterC2
  rw [force_later_preserves_first_five _ ⟨6, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterD2
  rw [force_later_preserves_first_five _ ⟨5, by decide⟩ (by decide)]

private theorem first_ten_preserves_first_five (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 5 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterA2 block) 5 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_five _ ⟨9, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddle55.afterA3
  rw [force_later_preserves_first_five _ ⟨8, by decide⟩ (by decide)]
  exact first_eight_preserves_first_five block

private theorem first_thirteen_preserves_first_five (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 5 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterA2 block) 5 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_five _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_five _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_five _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_five block

theorem first_round_source_preserves_first_five (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 5 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterA2 block) 5 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_five _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_five _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_five _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_five block

theorem first_sixteen_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (prior : (Cryptopals.MD4Path55.firstConditions0).all
      (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0).all
      (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step48_eq_initial_b,
    same4, same5] using prior

theorem source_first_round_reaches_first_sixteen (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have afterA2_same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial (Cryptopals.MD4FirstLowGuards55.afterA2 initial) 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4NaitoPrefix55.preparedPrefix initial) 4 := by
    unfold Cryptopals.MD4FirstLowGuards55.afterA2
    exact force_later_preserves_first_four _ ⟨4, by decide⟩ (by decide) _
  have same4 := (first_round_source_preserves_first_four initial).trans
    afterA2_same4.symm
  have same5 := first_round_source_preserves_first_five initial
  exact first_sixteen_preserved_by_prefixes _ _ same4 same5
    (source_after_a2_reaches_first_sixteen initial)

theorem d2_target_first_path (raw a2 : BitVec 32) :
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 13 = false ∧
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 25 = true ∧
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 18 =
      a2.getLsbD 18 ∧
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 19 =
      a2.getLsbD 19 ∧
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 20 =
      a2.getLsbD 20 ∧
    (Cryptopals.MD4FirstLowGuards55.d2Target raw a2).getLsbD 21 =
      a2.getLsbD 21 := by
  exact Cryptopals.MD4FirstLowGuards55.d2_target_first_path_bits raw a2

theorem step5_eq_first6 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 5 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[1] := by rfl

theorem first_twenty_two_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      (Cryptopals.MD4Path55.firstConditions1.take 6) =
        Cryptopals.MD4Path55.firstConditions0 ++ [
          ⟨5, 13, true, 49, 0⟩, ⟨5, 25, false, 49, 0⟩,
          ⟨5, 18, true, 4, 18⟩, ⟨5, 19, true, 4, 19⟩,
          ⟨5, 20, true, 4, 20⟩, ⟨5, 21, true, 4, 21⟩] := by rfl

theorem source_after_d2_reaches_first_twenty_two (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 6).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstLowGuards55.afterD2
          (Cryptopals.MD4FirstLowGuards55.afterA2 initial))) = true := by
  let before := Cryptopals.MD4FirstLowGuards55.afterA2 initial
  let after := Cryptopals.MD4FirstLowGuards55.afterD2 before
  have same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterD2
    exact force_later_preserves_first_five _ ⟨5, by decide⟩ (by decide) _
  have same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterD2
    exact force_later_preserves_first_four _ ⟨5, by decide⟩ (by decide) _
  have first16 := first_sixteen_preserved_by_prefixes before after
    same4 same5 (source_after_a2_reaches_first_sixteen initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6)[1] =
        Cryptopals.MD4FirstLowGuards55.d2Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 6)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 5)[1] := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterD2
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨5, by decide⟩ _
  obtain ⟨t13, t25, t18, t19, t20, t21⟩ := d2_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 6)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 5)[1]
  have bit13 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 13 = false := by
    rw [step5_eq_first6, output]; exact t13
  have bit25 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 25 = true := by
    rw [step5_eq_first6, output]; exact t25
  have bit18 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 18 =
      (Cryptopals.MD4Path55.stepWord after 4).getLsbD 18 := by
    rw [step5_eq_first6, output, step4_eq_first5, same5]; exact t18
  have bit19 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 19 =
      (Cryptopals.MD4Path55.stepWord after 4).getLsbD 19 := by
    rw [step5_eq_first6, output, step4_eq_first5, same5]; exact t19
  have bit20 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 20 =
      (Cryptopals.MD4Path55.stepWord after 4).getLsbD 20 := by
    rw [step5_eq_first6, output, step4_eq_first5, same5]; exact t20
  have bit21 : (Cryptopals.MD4Path55.stepWord after 5).getLsbD 21 =
      (Cryptopals.MD4Path55.stepWord after 4).getLsbD 21 := by
    rw [step5_eq_first6, output, step4_eq_first5, same5]; exact t21
  rw [first_twenty_two_decompose, List.all_append]
  rw [first16]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit13, bit25, bit18, bit19, bit20, bit21⟩

private theorem force_later_preserves_first_six (block : Block)
    (step : Fin 16) (later : 6 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 6 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 6 (by omega)

private theorem first_eight_preserves_first_six (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 6 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterD2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 6 := by
  unfold Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
  rw [force_later_preserves_first_six _ ⟨7, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstLowGuards55.afterC2
  rw [force_later_preserves_first_six _ ⟨6, by decide⟩ (by decide)]

private theorem first_ten_preserves_first_six (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 6 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterD2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 6 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_six _ ⟨9, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddle55.afterA3
  rw [force_later_preserves_first_six _ ⟨8, by decide⟩ (by decide)]
  exact first_eight_preserves_first_six block

private theorem first_thirteen_preserves_first_six (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 6 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterD2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 6 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_six _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_six _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_six _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_six block

theorem first_round_source_preserves_first_six (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 6 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterD2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 6 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_six _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_six _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_six _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_six block

theorem source_first_round_reaches_first_twenty_two (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 6).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let final := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let afterD2 := Cryptopals.MD4FirstLowGuards55.afterD2
    (Cryptopals.MD4FirstLowGuards55.afterA2 initial)
  have prior := source_after_d2_reaches_first_twenty_two initial
  have same6 := first_round_source_preserves_first_six initial
  have afterD2_same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial afterD2 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstLowGuards55.afterA2 initial) 5 := by
    unfold afterD2 Cryptopals.MD4FirstLowGuards55.afterD2
    exact force_later_preserves_first_five _ ⟨5, by decide⟩ (by decide) _
  have same5 := (first_round_source_preserves_first_five initial).trans
    afterD2_same5.symm
  rw [first_twenty_two_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_sixteen initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step4_eq_first5, step5_eq_first6, same5, same6] using tail

theorem c2_target_first_path (raw d2 : BitVec 32) :
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 13 = false ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 18 = false ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 21 = false ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 20 = true ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 12 =
      d2.getLsbD 12 ∧
    (Cryptopals.MD4FirstLowGuards55.c2Target raw d2).getLsbD 14 =
      d2.getLsbD 14 := by
  exact Cryptopals.MD4FirstLowGuards55.c2_target_first_path_bits raw d2

theorem step6_eq_first7 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 6 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 7)[1] := by rfl

theorem first_twenty_nine_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      (Cryptopals.MD4Path55.firstConditions1.take 13) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1.take 6) ++ [
          ⟨6, 13, true, 49, 0⟩, ⟨6, 18, true, 49, 0⟩,
          ⟨6, 19, true, 49, 0⟩, ⟨6, 21, true, 49, 0⟩,
          ⟨6, 20, false, 49, 0⟩, ⟨6, 12, true, 5, 12⟩,
          ⟨6, 14, true, 5, 14⟩] := by rfl

theorem first_twenty_two_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6)
    (prior : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 6).all
        (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 6).all
        (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.firstConditions1,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step5_eq_first6, step48_eq_initial_b,
    same4, same5, same6] using prior

theorem source_after_c2_reaches_first_twenty_nine (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 13).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstLowGuards55.afterC2
          (Cryptopals.MD4FirstLowGuards55.afterA2 initial))) = true := by
  let before := Cryptopals.MD4FirstLowGuards55.afterD2
    (Cryptopals.MD4FirstLowGuards55.afterA2 initial)
  let after := Cryptopals.MD4FirstLowGuards55.afterC2
    (Cryptopals.MD4FirstLowGuards55.afterA2 initial)
  have same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterC2
    exact force_later_preserves_first_four _ ⟨6, by decide⟩ (by decide) _
  have same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterC2
    exact force_later_preserves_first_five _ ⟨6, by decide⟩ (by decide) _
  have same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6 := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterC2
    exact force_later_preserves_first_six _ ⟨6, by decide⟩ (by decide) _
  have first22 := first_twenty_two_preserved_by_prefixes before after
    same4 same5 same6 (source_after_d2_reaches_first_twenty_two initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7)[1] =
        Cryptopals.MD4FirstLowGuards55.c2Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 7)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 6)[1] := by
    unfold after Cryptopals.MD4FirstLowGuards55.afterC2
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨6, by decide⟩ _
  obtain ⟨t13, t18, t19, t21, t20, t12, t14⟩ := c2_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 7)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 6)[1]
  have bit13 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 13 = false := by
    rw [step6_eq_first7, output]; exact t13
  have bit18 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 18 = false := by
    rw [step6_eq_first7, output]; exact t18
  have bit19 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 19 = false := by
    rw [step6_eq_first7, output]; exact t19
  have bit21 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 21 = false := by
    rw [step6_eq_first7, output]; exact t21
  have bit20 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 20 = true := by
    rw [step6_eq_first7, output]; exact t20
  have bit12 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 12 =
      (Cryptopals.MD4Path55.stepWord after 5).getLsbD 12 := by
    rw [step6_eq_first7, output, step5_eq_first6, same6]; exact t12
  have bit14 : (Cryptopals.MD4Path55.stepWord after 6).getLsbD 14 =
      (Cryptopals.MD4Path55.stepWord after 5).getLsbD 14 := by
    rw [step6_eq_first7, output, step5_eq_first6, same6]; exact t14
  rw [first_twenty_nine_decompose, List.all_append, first22]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit13, bit18, bit19, bit21, bit20, bit12, bit14⟩

private theorem force_later_preserves_first_seven (block : Block)
    (step : Fin 16) (later : 7 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 7 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 7 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 7 (by omega)

private theorem first_eight_preserves_first_seven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 7 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterC2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 7 := by
  unfold Cryptopals.MD4FirstLowGuards55.firstEight
    Cryptopals.MD4FirstLowGuards55.preparedLow
  rw [force_later_preserves_first_seven _ ⟨7, by decide⟩ (by decide)]

private theorem first_ten_preserves_first_seven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 7 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterC2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 7 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_seven _ ⟨9, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddle55.afterA3
  rw [force_later_preserves_first_seven _ ⟨8, by decide⟩ (by decide)]
  exact first_eight_preserves_first_seven block

private theorem first_thirteen_preserves_first_seven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 7 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterC2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 7 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_seven _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_seven _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_seven _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_seven block

theorem first_round_source_preserves_first_seven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 7 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.afterC2
        (Cryptopals.MD4FirstLowGuards55.afterA2 block)) 7 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_seven _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_seven _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_seven _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_seven block

theorem source_first_round_reaches_first_twenty_nine (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 13).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let afterC2 := Cryptopals.MD4FirstLowGuards55.afterC2
    (Cryptopals.MD4FirstLowGuards55.afterA2 initial)
  have prior := source_after_c2_reaches_first_twenty_nine initial
  have same7 := first_round_source_preserves_first_seven initial
  have afterC2_same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial afterC2 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstLowGuards55.afterD2
            (Cryptopals.MD4FirstLowGuards55.afterA2 initial)) 6 := by
    unfold afterC2 Cryptopals.MD4FirstLowGuards55.afterC2
    exact force_later_preserves_first_six _ ⟨6, by decide⟩ (by decide) _
  have same6 := (first_round_source_preserves_first_six initial).trans
    afterC2_same6.symm
  rw [first_twenty_nine_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_twenty_two initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step5_eq_first6, step6_eq_first7, same6, same7] using tail

theorem b2_target_first_path (raw c2 : BitVec 32) :
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 12 = true ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 13 = true ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 14 = false ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 18 = false ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 20 = false ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 21 = false ∧
    (Cryptopals.MD4FirstLowGuards55.b2Target raw c2).getLsbD 16 = false := by
  exact Cryptopals.MD4FirstLowGuards55.b2_target_first_path_bits raw c2

theorem step7_eq_first8 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 7 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 8)[1] := by rfl

theorem first_thirty_seven_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      (Cryptopals.MD4Path55.firstConditions2.take 5) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1.take 13) ++ [
          ⟨7, 12, false, 49, 0⟩, ⟨7, 13, false, 49, 0⟩,
          ⟨7, 14, true, 49, 0⟩, ⟨7, 18, true, 49, 0⟩,
          ⟨7, 19, true, 49, 0⟩, ⟨7, 20, true, 49, 0⟩,
          ⟨7, 21, true, 49, 0⟩, ⟨7, 16, true, 6, 16⟩] := by rfl

theorem first_twenty_nine_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6)
    (same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 7)
    (prior : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 13).all
        (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1.take 13).all
        (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.firstConditions1,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step5_eq_first6, step6_eq_first7,
    step48_eq_initial_b, same4, same5, same6, same7] using prior

theorem source_after_b2_reaches_first_thirty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 5).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstLowGuards55.firstEight initial)) = true := by
  let before := Cryptopals.MD4FirstLowGuards55.afterC2
    (Cryptopals.MD4FirstLowGuards55.afterA2 initial)
  let after := Cryptopals.MD4FirstLowGuards55.firstEight initial
  have same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4 := by
    unfold after Cryptopals.MD4FirstLowGuards55.firstEight
      Cryptopals.MD4FirstLowGuards55.preparedLow
    exact force_later_preserves_first_four _ ⟨7, by decide⟩ (by decide) _
  have same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5 := by
    unfold after Cryptopals.MD4FirstLowGuards55.firstEight
      Cryptopals.MD4FirstLowGuards55.preparedLow
    exact force_later_preserves_first_five _ ⟨7, by decide⟩ (by decide) _
  have same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6 := by
    unfold after Cryptopals.MD4FirstLowGuards55.firstEight
      Cryptopals.MD4FirstLowGuards55.preparedLow
    exact force_later_preserves_first_six _ ⟨7, by decide⟩ (by decide) _
  have same7 := first_eight_preserves_first_seven initial
  have first29 := first_twenty_nine_preserved_by_prefixes before after
    same4 same5 same6 same7 (source_after_c2_reaches_first_twenty_nine initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 8)[1] =
        Cryptopals.MD4FirstLowGuards55.b2Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 8)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 7)[1] := by
    unfold after Cryptopals.MD4FirstLowGuards55.firstEight
      Cryptopals.MD4FirstLowGuards55.preparedLow
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨7, by decide⟩ _
  have c2output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 7)[1] =
        Cryptopals.MD4FirstLowGuards55.c2Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial
            (Cryptopals.MD4FirstLowGuards55.afterD2
              (Cryptopals.MD4FirstLowGuards55.afterA2 initial)) 7)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial
            (Cryptopals.MD4FirstLowGuards55.afterD2
              (Cryptopals.MD4FirstLowGuards55.afterA2 initial)) 6)[1] := by
    unfold before Cryptopals.MD4FirstLowGuards55.afterC2
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial _ ⟨6, by decide⟩ _
  obtain ⟨t12, t13, t14, t18, t19, t20, t21, t16⟩ := b2_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 8)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 7)[1]
  have bit12 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 12 = true := by
    rw [step7_eq_first8, output]; exact t12
  have bit13 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 13 = true := by
    rw [step7_eq_first8, output]; exact t13
  have bit14 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 14 = false := by
    rw [step7_eq_first8, output]; exact t14
  have bit18 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 18 = false := by
    rw [step7_eq_first8, output]; exact t18
  have bit19 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 19 = false := by
    rw [step7_eq_first8, output]; exact t19
  have bit20 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 20 = false := by
    rw [step7_eq_first8, output]; exact t20
  have bit21 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 21 = false := by
    rw [step7_eq_first8, output]; exact t21
  have bit16 : (Cryptopals.MD4Path55.stepWord after 7).getLsbD 16 =
      (Cryptopals.MD4Path55.stepWord after 6).getLsbD 16 := by
    rw [step7_eq_first8, output, step6_eq_first7, same7, t16,
      c2output, Cryptopals.MD4FirstLowGuards55.c2_target_bit16_cleared]
  rw [first_thirty_seven_decompose, List.all_append, first29]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit12, bit13, bit14, bit18, bit19, bit20, bit21, bit16⟩

private theorem force_later_preserves_first_eight (block : Block)
    (step : Fin 16) (later : 8 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 8 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 8 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 8 (by omega)

private theorem first_ten_preserves_first_eight (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 8 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 8 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_eight _ ⟨9, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddle55.afterA3
  rw [force_later_preserves_first_eight _ ⟨8, by decide⟩ (by decide)]

private theorem first_thirteen_preserves_first_eight (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 8 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 8 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_eight _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_eight _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_eight _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_eight block

theorem first_round_source_preserves_first_eight (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 8 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstLowGuards55.firstEight block) 8 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_eight _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_eight _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_eight _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_eight block

theorem source_first_round_reaches_first_thirty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 5).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have prior := source_after_b2_reaches_first_thirty_seven initial
  have same8 := first_round_source_preserves_first_eight initial
  have same7 := first_round_source_preserves_first_seven initial
  have b2same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial (Cryptopals.MD4FirstLowGuards55.firstEight initial) 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstLowGuards55.afterC2
            (Cryptopals.MD4FirstLowGuards55.afterA2 initial)) 7 :=
    first_eight_preserves_first_seven initial
  rw [first_thirty_seven_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_twenty_nine initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  have first7same := same7.trans b2same7.symm
  simpa [Cryptopals.MD4Path55.holds,
    step6_eq_first7, step7_eq_first8, first7same, same8] using tail

theorem a3_target_first_path (raw b2 : BitVec 32) :
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 12 = true ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 13 = true ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 14 = true ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 21 = true ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 16 = false ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 18 = false ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 20 = false ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 22 =
      b2.getLsbD 22 ∧
    (Cryptopals.MD4FirstMiddle55.a3Target raw b2).getLsbD 25 =
      b2.getLsbD 25 := by
  simp [Cryptopals.MD4FirstMiddle55.a3Target,
    Cryptopals.MD4FirstMiddle55.a3Required,
    Cryptopals.MD4FirstMiddle55.a3Cleared,
    Cryptopals.MD4FirstMiddle55.a3Aligned,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step8_eq_first9 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 8 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 9)[1] := by rfl

theorem first_forty_seven_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      (Cryptopals.MD4Path55.firstConditions2.take 15) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2.take 5) ++ [
          ⟨8, 12, false, 49, 0⟩, ⟨8, 13, false, 49, 0⟩,
          ⟨8, 14, false, 49, 0⟩, ⟨8, 21, false, 49, 0⟩,
          ⟨8, 16, true, 49, 0⟩, ⟨8, 18, true, 49, 0⟩,
          ⟨8, 19, true, 49, 0⟩, ⟨8, 20, true, 49, 0⟩,
          ⟨8, 22, true, 7, 22⟩, ⟨8, 25, true, 7, 25⟩] := by rfl

theorem first_thirty_seven_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6)
    (same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 7)
    (same8 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 8 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 8)
    (prior : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 5).all
        (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 5).all
        (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.firstConditions1,
    Cryptopals.MD4Path55.firstConditions2,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step5_eq_first6, step6_eq_first7,
    step7_eq_first8, step48_eq_initial_b,
    same4, same5, same6, same7, same8] using prior

theorem source_after_a3_reaches_first_forty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 15).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddle55.afterA3
          (Cryptopals.MD4FirstLowGuards55.firstEight initial))) = true := by
  let before := Cryptopals.MD4FirstLowGuards55.firstEight initial
  let after := Cryptopals.MD4FirstMiddle55.afterA3 before
  have same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4 := by
    unfold after Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_four _ ⟨8, by decide⟩ (by decide) _
  have same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5 := by
    unfold after Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_five _ ⟨8, by decide⟩ (by decide) _
  have same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6 := by
    unfold after Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_six _ ⟨8, by decide⟩ (by decide) _
  have same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 7 := by
    unfold after Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_seven _ ⟨8, by decide⟩ (by decide) _
  have same8 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 8 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 8 := by
    unfold after Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_eight _ ⟨8, by decide⟩ (by decide) _
  have first37 := first_thirty_seven_preserved_by_prefixes before after
    same4 same5 same6 same7 same8
    (source_after_b2_reaches_first_thirty_seven initial)
  have output := Cryptopals.MD4FirstMiddle55.after_a3_forces_target before
  obtain ⟨t12, t13, t14, t21, t16, t18, t19, t20, t22, t25⟩ :=
    a3_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 9)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 8)[1]
  have bit12 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 12 = true := by
    rw [step8_eq_first9, output]; exact t12
  have bit13 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 13 = true := by
    rw [step8_eq_first9, output]; exact t13
  have bit14 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 14 = true := by
    rw [step8_eq_first9, output]; exact t14
  have bit21 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 21 = true := by
    rw [step8_eq_first9, output]; exact t21
  have bit16 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 16 = false := by
    rw [step8_eq_first9, output]; exact t16
  have bit18 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 18 = false := by
    rw [step8_eq_first9, output]; exact t18
  have bit19 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 19 = false := by
    rw [step8_eq_first9, output]; exact t19
  have bit20 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 20 = false := by
    rw [step8_eq_first9, output]; exact t20
  have bit22 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 22 =
      (Cryptopals.MD4Path55.stepWord after 7).getLsbD 22 := by
    rw [step8_eq_first9, output, step7_eq_first8, same8]; exact t22
  have bit25 : (Cryptopals.MD4Path55.stepWord after 8).getLsbD 25 =
      (Cryptopals.MD4Path55.stepWord after 7).getLsbD 25 := by
    rw [step8_eq_first9, output, step7_eq_first8, same8]; exact t25
  rw [first_forty_seven_decompose, List.all_append, first37]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit12, bit13, bit14, bit21, bit16, bit18, bit19, bit20,
    bit22, bit25⟩

private theorem force_later_preserves_first_nine (block : Block)
    (step : Fin 16) (later : 9 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 9 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 9 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 9 (by omega)

private theorem first_ten_preserves_first_nine (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 9 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.afterA3
        (Cryptopals.MD4FirstLowGuards55.firstEight block)) 9 := by
  unfold Cryptopals.MD4FirstMiddle55.firstTen
    Cryptopals.MD4FirstMiddle55.afterD3
  rw [force_later_preserves_first_nine _ ⟨9, by decide⟩ (by decide)]

private theorem first_thirteen_preserves_first_nine (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 9 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.afterA3
        (Cryptopals.MD4FirstLowGuards55.firstEight block)) 9 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_nine _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_nine _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_nine _ ⟨10, by decide⟩ (by decide)]
  exact first_ten_preserves_first_nine block

theorem first_round_source_preserves_first_nine (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 9 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.afterA3
        (Cryptopals.MD4FirstLowGuards55.firstEight block)) 9 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_nine _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_nine _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_nine _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_nine block

theorem source_first_round_reaches_first_forty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 15).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have prior := source_after_a3_reaches_first_forty_seven initial
  have same9 := first_round_source_preserves_first_nine initial
  have afterA3_same8 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddle55.afterA3
          (Cryptopals.MD4FirstLowGuards55.firstEight initial)) 8 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstLowGuards55.firstEight initial) 8 := by
    unfold Cryptopals.MD4FirstMiddle55.afterA3
    exact force_later_preserves_first_eight _ ⟨8, by decide⟩ (by decide) _
  have same8 := (first_round_source_preserves_first_eight initial).trans
    afterA3_same8.symm
  rw [first_forty_seven_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_thirty_seven initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step7_eq_first8, step8_eq_first9, same8, same9] using tail

theorem d3_target_first_path (raw a3 : BitVec 32) :
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 16 = false ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 22 = false ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 12 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 13 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 14 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 20 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 21 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 25 = true ∧
    (Cryptopals.MD4FirstMiddle55.d3Target raw a3).getLsbD 29 =
      a3.getLsbD 29 := by
  simp [Cryptopals.MD4FirstMiddle55.d3Target,
    Cryptopals.MD4FirstMiddle55.d3Required,
    Cryptopals.MD4FirstMiddle55.d3Cleared,
    Cryptopals.MD4FirstMiddle55.d3AlignedEarly,
    Cryptopals.MD4FirstMiddle55.d3AlignedMulti,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step9_eq_first10 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 9 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 10)[1] := by rfl

theorem first_fifty_seven_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      (Cryptopals.MD4Path55.firstConditions3.take 9) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2.take 15) ++ [
          ⟨9, 16, true, 49, 0⟩, ⟨9, 19, true, 49, 0⟩,
          ⟨9, 22, true, 49, 0⟩, ⟨9, 12, false, 49, 0⟩,
          ⟨9, 13, false, 49, 0⟩, ⟨9, 14, false, 49, 0⟩,
          ⟨9, 20, false, 49, 0⟩, ⟨9, 21, false, 49, 0⟩,
          ⟨9, 25, false, 49, 0⟩, ⟨9, 29, true, 8, 29⟩] := by rfl

theorem first_forty_seven_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6)
    (same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 7)
    (same8 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 8 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 8)
    (same9 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 9 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 9)
    (prior : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 15).all
        (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2.take 15).all
        (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.firstConditions1,
    Cryptopals.MD4Path55.firstConditions2,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step5_eq_first6, step6_eq_first7,
    step7_eq_first8, step8_eq_first9, step48_eq_initial_b,
    same4, same5, same6, same7, same8, same9] using prior

theorem source_after_d3_reaches_first_fifty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3.take 9).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddle55.firstTen initial)) = true := by
  let before := Cryptopals.MD4FirstMiddle55.afterA3
    (Cryptopals.MD4FirstLowGuards55.firstEight initial)
  let after := Cryptopals.MD4FirstMiddle55.firstTen initial
  have samePrefix (n : Nat) (bound : n ≤ 9) :
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial after n =
          Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before n := by
    unfold after Cryptopals.MD4FirstMiddle55.firstTen
      Cryptopals.MD4FirstMiddle55.afterD3
    exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial before ⟨9, by decide⟩ _ n (by omega)
  have first47 := first_forty_seven_preserved_by_prefixes before after
    (samePrefix 4 (by decide)) (samePrefix 5 (by decide))
    (samePrefix 6 (by decide)) (samePrefix 7 (by decide))
    (samePrefix 8 (by decide)) (samePrefix 9 (by decide))
    (source_after_a3_reaches_first_forty_seven initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 10)[1] =
        Cryptopals.MD4FirstMiddle55.d3Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 10)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 9)[1] := by
    exact Cryptopals.MD4FirstMiddle55.after_d3_forces_target
      (Cryptopals.MD4FirstLowGuards55.firstEight initial)
  obtain ⟨t16, t19, t22, t12, t13, t14, t20, t21, t25, t29⟩ :=
    d3_target_first_path
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial before 10)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial before 9)[1]
  have bit16 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 16 = false := by
    rw [step9_eq_first10, output]; exact t16
  have bit19 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 19 = false := by
    rw [step9_eq_first10, output]; exact t19
  have bit22 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 22 = false := by
    rw [step9_eq_first10, output]; exact t22
  have bit12 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 12 = true := by
    rw [step9_eq_first10, output]; exact t12
  have bit13 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 13 = true := by
    rw [step9_eq_first10, output]; exact t13
  have bit14 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 14 = true := by
    rw [step9_eq_first10, output]; exact t14
  have bit20 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 20 = true := by
    rw [step9_eq_first10, output]; exact t20
  have bit21 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 21 = true := by
    rw [step9_eq_first10, output]; exact t21
  have bit25 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 25 = true := by
    rw [step9_eq_first10, output]; exact t25
  have bit29 : (Cryptopals.MD4Path55.stepWord after 9).getLsbD 29 =
      (Cryptopals.MD4Path55.stepWord after 8).getLsbD 29 := by
    rw [step9_eq_first10, output, step8_eq_first9, samePrefix 9 (by decide)]
    exact t29
  rw [first_fifty_seven_decompose, List.all_append, first47]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit16, bit19, bit22, bit12, bit13, bit14, bit20, bit21,
    bit25, bit29⟩

private theorem force_later_preserves_first_ten (block : Block)
    (step : Fin 16) (later : 10 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 10 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 10 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 10 (by omega)

private theorem first_thirteen_preserves_first_ten (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 10 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 10 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_ten _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_ten _ ⟨11, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterC3
  rw [force_later_preserves_first_ten _ ⟨10, by decide⟩ (by decide)]

theorem first_round_source_preserves_first_ten (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 10 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddle55.firstTen block) 10 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_ten _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_ten _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_ten _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_ten block

theorem source_first_round_reaches_first_fifty_seven (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3.take 9).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have prior := source_after_d3_reaches_first_fifty_seven initial
  have same10 := first_round_source_preserves_first_ten initial
  have same9 := (first_round_source_preserves_first_nine initial).trans
    (first_ten_preserves_first_nine initial).symm
  rw [first_fifty_seven_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_forty_seven initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step8_eq_first9, step9_eq_first10, same9, same10] using tail

theorem c3_target_first_path (raw d3 : BitVec 32) :
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 20 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 21 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 22 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 25 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 16 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 29 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.c3Target raw d3).getLsbD 31 =
      d3.getLsbD 31 := by
  simp [Cryptopals.MD4FirstMiddleTail55.c3Target,
    Cryptopals.MD4FirstMiddleTail55.c3Required,
    Cryptopals.MD4FirstMiddleTail55.c3BaseClear,
    Cryptopals.MD4FirstMiddleTail55.c3MultiClear,
    Cryptopals.MD4FirstMiddleTail55.shield,
    Cryptopals.MD4FirstM14Guards55.d4ForcedOnes,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step10_eq_first11 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 10 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[1] := by rfl

theorem first_sixty_five_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      (Cryptopals.MD4Path55.firstConditions4.take 1) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3.take 9) ++ [
          ⟨10, 19, true, 49, 0⟩, ⟨10, 20, true, 49, 0⟩,
          ⟨10, 21, true, 49, 0⟩, ⟨10, 22, true, 49, 0⟩,
          ⟨10, 25, true, 49, 0⟩, ⟨10, 16, false, 49, 0⟩,
          ⟨10, 29, false, 49, 0⟩, ⟨10, 31, true, 9, 31⟩] := by rfl

theorem first_fifty_seven_preserved_by_prefixes (before after : Block)
    (same4 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 4 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 4)
    (same5 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 5 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 5)
    (same6 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 6 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 6)
    (same7 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 7 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 7)
    (same8 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 8 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 8)
    (same9 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 9 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 9)
    (same10 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 10 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 10)
    (prior : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3.take 9).all
        (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3.take 9).all
        (Cryptopals.MD4Path55.holds after) = true := by
  simpa [Cryptopals.MD4Path55.firstConditions0,
    Cryptopals.MD4Path55.firstConditions1,
    Cryptopals.MD4Path55.firstConditions2,
    Cryptopals.MD4Path55.firstConditions3,
    Cryptopals.MD4Path55.holds,
    step0_eq_first4_a, step1_eq_first4_d,
    step2_eq_first4_c, step3_eq_first4_b,
    step4_eq_first5, step5_eq_first6, step6_eq_first7,
    step7_eq_first8, step8_eq_first9, step9_eq_first10,
    step48_eq_initial_b, same4, same5, same6, same7,
    same8, same9, same10] using prior

theorem source_after_c3_reaches_first_sixty_five (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 1).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.afterC3
          (Cryptopals.MD4FirstMiddle55.firstTen initial))) = true := by
  let before := Cryptopals.MD4FirstMiddle55.firstTen initial
  let after := Cryptopals.MD4FirstMiddleTail55.afterC3 before
  have samePrefix (n : Nat) (bound : n ≤ 10) :
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial after n =
          Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before n := by
    unfold after Cryptopals.MD4FirstMiddleTail55.afterC3
    exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial before ⟨10, by decide⟩ _ n (by omega)
  have first57 := first_fifty_seven_preserved_by_prefixes before after
    (samePrefix 4 (by decide)) (samePrefix 5 (by decide))
    (samePrefix 6 (by decide)) (samePrefix 7 (by decide))
    (samePrefix 8 (by decide)) (samePrefix 9 (by decide))
    (samePrefix 10 (by decide))
    (source_after_d3_reaches_first_fifty_seven initial)
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 11)[1] =
        Cryptopals.MD4FirstMiddleTail55.c3Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 11)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 10)[1] := by
    exact Cryptopals.MD4FirstMiddleTail55.after_c3_forces_target before
  obtain ⟨t19, t20, t21, t22, t25, t16, t29, t31⟩ := c3_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 11)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 10)[1]
  have bit19 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 19 = false := by
    rw [step10_eq_first11, output]; exact t19
  have bit20 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 20 = false := by
    rw [step10_eq_first11, output]; exact t20
  have bit21 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 21 = false := by
    rw [step10_eq_first11, output]; exact t21
  have bit22 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 22 = false := by
    rw [step10_eq_first11, output]; exact t22
  have bit25 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 25 = false := by
    rw [step10_eq_first11, output]; exact t25
  have bit16 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 16 = true := by
    rw [step10_eq_first11, output]; exact t16
  have bit29 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 29 = true := by
    rw [step10_eq_first11, output]; exact t29
  have bit31 : (Cryptopals.MD4Path55.stepWord after 10).getLsbD 31 =
      (Cryptopals.MD4Path55.stepWord after 9).getLsbD 31 := by
    rw [step10_eq_first11, output, step9_eq_first10,
      samePrefix 10 (by decide)]
    exact t31
  rw [first_sixty_five_decompose, List.all_append, first57]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit19, bit20, bit21, bit22, bit25, bit16, bit29, bit31⟩

private theorem force_later_preserves_first_eleven (block : Block)
    (step : Fin 16) (later : 11 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 11 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 11 (by omega)

private theorem first_thirteen_preserves_first_eleven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 11 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.afterC3
        (Cryptopals.MD4FirstMiddle55.firstTen block)) 11 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_eleven _ ⟨12, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstMiddleTail55.afterB3
  rw [force_later_preserves_first_eleven _ ⟨11, by decide⟩ (by decide)]

theorem first_round_source_preserves_first_eleven (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 11 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.afterC3
        (Cryptopals.MD4FirstMiddle55.firstTen block)) 11 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_eleven _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_eleven _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_eleven _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_eleven block

theorem source_first_round_reaches_first_sixty_five (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 1).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have prior := source_after_c3_reaches_first_sixty_five initial
  have same11 := first_round_source_preserves_first_eleven initial
  have c3same10 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddleTail55.afterC3
          (Cryptopals.MD4FirstMiddle55.firstTen initial)) 10 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddle55.firstTen initial) 10 := by
    unfold Cryptopals.MD4FirstMiddleTail55.afterC3
    exact force_later_preserves_first_ten _ ⟨10, by decide⟩ (by decide) _
  have same10 := (first_round_source_preserves_first_ten initial).trans
    c3same10.symm
  rw [first_sixty_five_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_fifty_seven initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step9_eq_first10, step10_eq_first11, same10, same11] using tail

theorem b3_target_first_path (raw c3 : BitVec 32) :
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 20 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 21 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 25 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 19 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 29 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 31 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.b3Target raw c3).getLsbD 22 =
      c3.getLsbD 22 := by
  simp [Cryptopals.MD4FirstMiddleTail55.b3Target,
    Cryptopals.MD4FirstMiddleTail55.b3BaseSet,
    Cryptopals.MD4FirstMiddleTail55.b3BaseClear,
    Cryptopals.MD4FirstMiddleTail55.b3MultiSet,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step11_eq_first12 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 11 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 12)[1] := by rfl

theorem first_seventy_two_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      (Cryptopals.MD4Path55.firstConditions4.take 8) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3 ++
          Cryptopals.MD4Path55.firstConditions4.take 1) ++ [
          ⟨11, 20, false, 49, 0⟩, ⟨11, 21, false, 49, 0⟩,
          ⟨11, 25, false, 49, 0⟩, ⟨11, 19, true, 49, 0⟩,
          ⟨11, 29, true, 49, 0⟩, ⟨11, 31, true, 49, 0⟩,
          ⟨11, 22, true, 10, 22⟩] := by rfl

theorem source_after_b3_reaches_first_seventy_two (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 8).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.afterB3
          (Cryptopals.MD4FirstMiddle55.firstTen initial))) = true := by
  let before := Cryptopals.MD4FirstMiddleTail55.afterC3
    (Cryptopals.MD4FirstMiddle55.firstTen initial)
  let after := Cryptopals.MD4FirstMiddleTail55.afterB3
    (Cryptopals.MD4FirstMiddle55.firstTen initial)
  have samePrefix (n : Nat) (bound : n ≤ 11) :
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial after n =
          Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before n := by
    unfold after Cryptopals.MD4FirstMiddleTail55.afterB3
    exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
      Cryptopals.MD4.initial before ⟨11, by decide⟩ _ n (by omega)
  have prior := source_after_c3_reaches_first_sixty_five initial
  rw [first_sixty_five_decompose, List.all_append] at prior
  simp only [Bool.and_eq_true] at prior
  obtain ⟨first57before, c3tail⟩ := prior
  have first57 := first_fifty_seven_preserved_by_prefixes before after
    (samePrefix 4 (by decide)) (samePrefix 5 (by decide))
    (samePrefix 6 (by decide)) (samePrefix 7 (by decide))
    (samePrefix 8 (by decide)) (samePrefix 9 (by decide))
    (samePrefix 10 (by decide)) first57before
  have c3tailAfter : ([⟨10, 19, true, 49, 0⟩,
      ⟨10, 20, true, 49, 0⟩, ⟨10, 21, true, 49, 0⟩,
      ⟨10, 22, true, 49, 0⟩, ⟨10, 25, true, 49, 0⟩,
      ⟨10, 16, false, 49, 0⟩, ⟨10, 29, false, 49, 0⟩,
      ⟨10, 31, true, 9, 31⟩] :
      List Cryptopals.MD4Path55.BitCondition).all
        (Cryptopals.MD4Path55.holds after) = true := by
    simpa [Cryptopals.MD4Path55.holds,
      step9_eq_first10, step10_eq_first11,
      samePrefix 10 (by decide), samePrefix 11 (by decide)] using c3tail
  have first65 : (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 1).all
        (Cryptopals.MD4Path55.holds after) = true := by
    rw [first_sixty_five_decompose, List.all_append]
    simp only [Bool.and_eq_true]
    exact ⟨first57, c3tailAfter⟩
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 12)[1] =
        Cryptopals.MD4FirstMiddleTail55.b3Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 12)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 11)[1] := by
    exact Cryptopals.MD4FirstMiddleTail55.after_b3_forces_target
      (Cryptopals.MD4FirstMiddle55.firstTen initial)
  obtain ⟨t20, t21, t25, t19, t29, t31, t22⟩ := b3_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 12)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 11)[1]
  have bit20 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 20 = true := by
    rw [step11_eq_first12, output]; exact t20
  have bit21 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 21 = true := by
    rw [step11_eq_first12, output]; exact t21
  have bit25 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 25 = true := by
    rw [step11_eq_first12, output]; exact t25
  have bit19 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 19 = false := by
    rw [step11_eq_first12, output]; exact t19
  have bit29 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 29 = false := by
    rw [step11_eq_first12, output]; exact t29
  have bit31 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 31 = false := by
    rw [step11_eq_first12, output]; exact t31
  have bit22 : (Cryptopals.MD4Path55.stepWord after 11).getLsbD 22 =
      (Cryptopals.MD4Path55.stepWord after 10).getLsbD 22 := by
    rw [step11_eq_first12, output, step10_eq_first11,
      samePrefix 11 (by decide)]
    exact t22
  rw [first_seventy_two_decompose, List.all_append, first65]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit20, bit21, bit25, bit19, bit29, bit31, bit22⟩

private theorem force_later_preserves_first_twelve (block : Block)
    (step : Fin 16) (later : 12 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 12 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 12 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 12 (by omega)

private theorem first_thirteen_preserves_first_twelve (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstThirteen block) 12 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.afterB3
        (Cryptopals.MD4FirstMiddle55.firstTen block)) 12 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstThirteen
    Cryptopals.MD4FirstMiddleTail55.afterA4
  rw [force_later_preserves_first_twelve _ ⟨12, by decide⟩ (by decide)]

theorem first_round_source_preserves_first_twelve (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 12 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.afterB3
        (Cryptopals.MD4FirstMiddle55.firstTen block)) 12 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_twelve _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_twelve _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_twelve _ ⟨13, by decide⟩ (by decide)]
  exact first_thirteen_preserves_first_twelve block

theorem source_first_round_reaches_first_seventy_two (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 8).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  have prior := source_after_b3_reaches_first_seventy_two initial
  have same12 := first_round_source_preserves_first_twelve initial
  have b3same11 : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
        (Cryptopals.MD4FirstMiddleTail55.afterB3
          (Cryptopals.MD4FirstMiddle55.firstTen initial)) 11 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial
          (Cryptopals.MD4FirstMiddleTail55.afterC3
            (Cryptopals.MD4FirstMiddle55.firstTen initial)) 11 := by
    unfold Cryptopals.MD4FirstMiddleTail55.afterB3
    exact force_later_preserves_first_eleven _ ⟨11, by decide⟩ (by decide) _
  have same11 := (first_round_source_preserves_first_eleven initial).trans
    b3same11.symm
  rw [first_seventy_two_decompose, List.all_append] at prior ⊢
  simp only [Bool.and_eq_true] at prior ⊢
  refine ⟨source_first_round_reaches_first_sixty_five initial, ?_⟩
  rcases prior with ⟨_, tail⟩
  simpa [Cryptopals.MD4Path55.holds,
    step10_eq_first11, step11_eq_first12, same11, same12] using tail

theorem a4_target_first_path (raw b3 : BitVec 32) :
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 29 = true ∧
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 22 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 25 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 31 = false ∧
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 26 =
      b3.getLsbD 26 ∧
    (Cryptopals.MD4FirstMiddleTail55.a4Target raw b3).getLsbD 28 =
      b3.getLsbD 28 := by
  simp [Cryptopals.MD4FirstMiddleTail55.a4Target,
    Cryptopals.MD4FirstMiddleTail55.a4BaseClear,
    Cryptopals.MD4FirstMiddleTail55.a4Aligned,
    Cryptopals.MD4FirstMiddleTail55.a4MultiSet,
    Cryptopals.MD4FirstMiddleTail55.shield,
    Cryptopals.MD4FirstM14Guards55.d4ForcedOnes,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step12_eq_first13 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 12 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 13)[1] := by rfl

theorem first_seventy_eight_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      (Cryptopals.MD4Path55.firstConditions4.take 14) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3 ++
          Cryptopals.MD4Path55.firstConditions4.take 8) ++ [
          ⟨12, 29, false, 49, 0⟩, ⟨12, 22, true, 49, 0⟩,
          ⟨12, 25, true, 49, 0⟩, ⟨12, 31, true, 49, 0⟩,
          ⟨12, 26, true, 11, 26⟩, ⟨12, 28, true, 11, 28⟩] := by rfl

private theorem force_later_preserves_first_thirteen (block : Block)
    (step : Fin 16) (later : 13 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 13 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 13 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 13 (by omega)

theorem first_round_source_preserves_first_thirteen (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 13 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.afterA4
        (Cryptopals.MD4FirstMiddle55.firstTen block)) 13 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_thirteen _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_thirteen _ ⟨14, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterD4
  rw [force_later_preserves_first_thirteen _ ⟨13, by decide⟩ (by decide)]
  rfl

theorem source_first_round_reaches_first_seventy_eight (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4.take 14).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let final := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let before := Cryptopals.MD4FirstMiddleTail55.afterB3
    (Cryptopals.MD4FirstMiddle55.firstTen initial)
  have same13 := first_round_source_preserves_first_thirteen initial
  have same12 := first_round_source_preserves_first_twelve initial
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 13)[1] =
        Cryptopals.MD4FirstMiddleTail55.a4Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 13)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 12)[1] := by
    rw [same13]
    exact Cryptopals.MD4FirstMiddleTail55.after_a4_forces_target
      (Cryptopals.MD4FirstMiddle55.firstTen initial)
  obtain ⟨t29, t22, t25, t31, t26, t28⟩ := a4_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 13)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 12)[1]
  have bit29 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 29 = true := by
    rw [step12_eq_first13, output]; exact t29
  have bit22 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 22 = false := by
    rw [step12_eq_first13, output]; exact t22
  have bit25 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 25 = false := by
    rw [step12_eq_first13, output]; exact t25
  have bit31 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 31 = false := by
    rw [step12_eq_first13, output]; exact t31
  have bit26 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 26 =
      (Cryptopals.MD4Path55.stepWord final 11).getLsbD 26 := by
    rw [step12_eq_first13, output, step11_eq_first12, same12]
    exact t26
  have bit28 : (Cryptopals.MD4Path55.stepWord final 12).getLsbD 28 =
      (Cryptopals.MD4Path55.stepWord final 11).getLsbD 28 := by
    rw [step12_eq_first13, output, step11_eq_first12, same12]
    exact t28
  rw [first_seventy_eight_decompose, List.all_append]
  rw [source_first_round_reaches_first_seventy_two initial]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit29, bit22, bit25, bit31, bit26, bit28⟩

theorem d4_target_first_path (raw a4 : BitVec 32) :
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 22 = false ∧
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 25 = false ∧
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 29 = false ∧
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 26 = true ∧
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 28 = true ∧
    (Cryptopals.MD4FirstM14Guards55.d4Target raw a4).getLsbD 31 = true := by
  simp [Cryptopals.MD4FirstM14Guards55.d4Target,
    Cryptopals.MD4FirstM14Guards55.selectorMask,
    Cryptopals.MD4FirstM14Guards55.d4ForcedOnes,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step13_eq_first14 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 13 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 14)[1] := by rfl

theorem first_eighty_four_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      (Cryptopals.MD4Path55.firstConditions5.take 4) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3 ++
          Cryptopals.MD4Path55.firstConditions4.take 14) ++ [
          ⟨13, 22, true, 49, 0⟩, ⟨13, 25, true, 49, 0⟩,
          ⟨13, 29, true, 49, 0⟩, ⟨13, 26, false, 49, 0⟩,
          ⟨13, 28, false, 49, 0⟩, ⟨13, 31, false, 49, 0⟩] := by rfl

private theorem force_later_preserves_first_fourteen (block : Block)
    (step : Fin 16) (later : 14 ≤ step.val) (target : BitVec 32) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.forceFirstRoundStep
        Cryptopals.MD4.initial block step target) 14 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 14 := by
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial block step target 14 (by omega)

theorem first_round_source_preserves_first_fourteen (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 14 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstM14Guards55.afterD4
        (Cryptopals.MD4FirstMiddleTail55.firstThirteen block)) 14 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  rw [force_later_preserves_first_fourteen _ ⟨15, by decide⟩ (by decide)]
  unfold Cryptopals.MD4FirstM14Guards55.afterC4
  rw [force_later_preserves_first_fourteen _ ⟨14, by decide⟩ (by decide)]

theorem source_first_round_reaches_first_eighty_four (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      Cryptopals.MD4Path55.firstConditions5.take 4).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let final := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let before := Cryptopals.MD4FirstMiddleTail55.firstThirteen initial
  have same14 := first_round_source_preserves_first_fourteen initial
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 14)[1] =
        Cryptopals.MD4FirstM14Guards55.d4Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 14)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 13)[1] := by
    rw [same14]
    unfold Cryptopals.MD4FirstM14Guards55.afterD4
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨13, by decide⟩ _
  obtain ⟨t22, t25, t29, t26, t28, t31⟩ := d4_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 14)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 13)[1]
  have bit22 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 22 = false := by
    rw [step13_eq_first14, output]; exact t22
  have bit25 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 25 = false := by
    rw [step13_eq_first14, output]; exact t25
  have bit29 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 29 = false := by
    rw [step13_eq_first14, output]; exact t29
  have bit26 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 26 = true := by
    rw [step13_eq_first14, output]; exact t26
  have bit28 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 28 = true := by
    rw [step13_eq_first14, output]; exact t28
  have bit31 : (Cryptopals.MD4Path55.stepWord final 13).getLsbD 31 = true := by
    rw [step13_eq_first14, output]; exact t31
  rw [first_eighty_four_decompose, List.all_append]
  rw [source_first_round_reaches_first_seventy_eight initial]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit22, bit25, bit29, bit26, bit28, bit31⟩

theorem c4_target_first_path (raw d4 : BitVec 32) :
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 26 = false ∧
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 28 = false ∧
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 29 = false ∧
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 22 = true ∧
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 25 = true ∧
    (Cryptopals.MD4FirstM14Guards55.c4Target raw d4).getLsbD 18 =
      d4.getLsbD 18 := by
  simp [Cryptopals.MD4FirstM14Guards55.c4Target,
    Cryptopals.MD4FirstM14Guards55.selectorMask,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step14_eq_first15 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 14 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 15)[1] := by rfl

theorem first_ninety_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      (Cryptopals.MD4Path55.firstConditions5.take 10) =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3 ++
          Cryptopals.MD4Path55.firstConditions4 ++
          Cryptopals.MD4Path55.firstConditions5.take 4) ++ [
          ⟨14, 26, true, 49, 0⟩, ⟨14, 28, true, 49, 0⟩,
          ⟨14, 29, true, 49, 0⟩, ⟨14, 22, false, 49, 0⟩,
          ⟨14, 25, false, 49, 0⟩, ⟨14, 18, true, 13, 18⟩] := by rfl

theorem first_round_source_preserves_first_fifteen (block : Block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource block) 15 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4FirstM14Guards55.afterC4
        (Cryptopals.MD4FirstMiddleTail55.firstThirteen block)) 15 := by
  unfold Cryptopals.MD4FirstMiddleTail55.firstRoundSource
    Cryptopals.MD4FirstM14Guards55.preparedM14
  exact Cryptopals.MD4ModificationCore.force_first_round_step_preserves_prefix
    Cryptopals.MD4.initial _ ⟨15, by decide⟩ _ 15 (by decide)

theorem source_first_round_reaches_first_ninety (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      Cryptopals.MD4Path55.firstConditions5.take 10).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let final := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let before := Cryptopals.MD4FirstM14Guards55.afterD4
    (Cryptopals.MD4FirstMiddleTail55.firstThirteen initial)
  have same15 := first_round_source_preserves_first_fifteen initial
  have same14 := first_round_source_preserves_first_fourteen initial
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 15)[1] =
        Cryptopals.MD4FirstM14Guards55.c4Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 15)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial before 14)[1] := by
    rw [same15]
    unfold Cryptopals.MD4FirstM14Guards55.afterC4
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial before ⟨14, by decide⟩ _
  obtain ⟨t26, t28, t29, t22, t25, t18⟩ := c4_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 15)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial before 14)[1]
  have bit26 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 26 = false := by
    rw [step14_eq_first15, output]; exact t26
  have bit28 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 28 = false := by
    rw [step14_eq_first15, output]; exact t28
  have bit29 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 29 = false := by
    rw [step14_eq_first15, output]; exact t29
  have bit22 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 22 = true := by
    rw [step14_eq_first15, output]; exact t22
  have bit25 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 25 = true := by
    rw [step14_eq_first15, output]; exact t25
  have bit18 : (Cryptopals.MD4Path55.stepWord final 14).getLsbD 18 =
      (Cryptopals.MD4Path55.stepWord final 13).getLsbD 18 := by
    rw [step14_eq_first15, output, step13_eq_first14, same14]
    exact t18
  rw [first_ninety_decompose, List.all_append]
  rw [source_first_round_reaches_first_eighty_four initial]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit26, bit28, bit29, bit22, bit25, bit18⟩

theorem b4_target_first_path (raw c4 d4 : BitVec 32) :
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 25 =
      c4.getLsbD 25 ∧
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 26 = true ∧
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 28 = true ∧
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 18 = false ∧
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 29 = false ∧
    (Cryptopals.MD4FirstM14Guards55.b4Target raw c4 d4).getLsbD 31 =
      c4.getLsbD 31 := by
  simp [Cryptopals.MD4FirstM14Guards55.b4Target,
    Cryptopals.MD4FirstM14Guards55.selectorMask,
    Cryptopals.MD4TargetBits55.align,
    Cryptopals.MD4TargetBits55.bit]

theorem step15_eq_first16 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 15 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16)[1] := by rfl

theorem first_ninety_seven_decompose :
    Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      Cryptopals.MD4Path55.firstConditions5 ++
      Cryptopals.MD4Path55.firstConditions6 =
        (Cryptopals.MD4Path55.firstConditions0 ++
          Cryptopals.MD4Path55.firstConditions1 ++
          Cryptopals.MD4Path55.firstConditions2 ++
          Cryptopals.MD4Path55.firstConditions3 ++
          Cryptopals.MD4Path55.firstConditions4 ++
          Cryptopals.MD4Path55.firstConditions5.take 10) ++ [
          ⟨15, 25, false, 49, 0⟩, ⟨15, 26, false, 49, 0⟩,
          ⟨15, 28, false, 49, 0⟩, ⟨15, 18, true, 49, 0⟩,
          ⟨15, 29, true, 49, 0⟩, ⟨15, 25, true, 14, 25⟩,
          ⟨15, 31, true, 14, 31⟩] := by rfl

theorem source_first_round_reaches_all_first_conditions (initial : Block) :
    (Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      Cryptopals.MD4Path55.firstConditions5 ++
      Cryptopals.MD4Path55.firstConditions6).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  let final := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let beforeC4 := Cryptopals.MD4FirstM14Guards55.afterD4
    (Cryptopals.MD4FirstMiddleTail55.firstThirteen initial)
  let beforeB4 := Cryptopals.MD4FirstM14Guards55.afterC4
    (Cryptopals.MD4FirstMiddleTail55.firstThirteen initial)
  have same15 := first_round_source_preserves_first_fifteen initial
  have c4output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeB4 15)[1] =
        Cryptopals.MD4FirstM14Guards55.c4Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial beforeC4 15)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial beforeC4 14)[1] := by
    unfold beforeB4 Cryptopals.MD4FirstM14Guards55.afterC4
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial beforeC4 ⟨14, by decide⟩ _
  obtain ⟨_, _, _, _, c4t25, _⟩ := c4_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeC4 15)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeC4 14)[1]
  have c4bit25 : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeB4 15)[1].getLsbD 25 = true := by
    rw [c4output]
    exact c4t25
  have output : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 16)[1] =
        Cryptopals.MD4FirstM14Guards55.b4Target
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial beforeB4 16)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial beforeB4 15)[1]
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial beforeB4 14)[1] := by
    unfold final Cryptopals.MD4FirstMiddleTail55.firstRoundSource
      Cryptopals.MD4FirstM14Guards55.preparedM14
    exact Cryptopals.MD4ModificationCore.force_first_round_step_forces_output
      Cryptopals.MD4.initial beforeB4 ⟨15, by decide⟩ _
  obtain ⟨t25, t26, t28, t18, t29, t31⟩ := b4_target_first_path
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeB4 16)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeB4 15)[1]
    (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial beforeB4 14)[1]
  have bit25 : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 25 = true := by
    rw [step15_eq_first16, output, t25]
    exact c4bit25
  have bit26 : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 26 = true := by
    rw [step15_eq_first16, output]; exact t26
  have bit28 : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 28 = true := by
    rw [step15_eq_first16, output]; exact t28
  have bit18 : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 18 = false := by
    rw [step15_eq_first16, output]; exact t18
  have bit29 : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 29 = false := by
    rw [step15_eq_first16, output]; exact t29
  have bit25aligned : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 25 =
      (Cryptopals.MD4Path55.stepWord final 14).getLsbD 25 := by
    rw [step15_eq_first16, output, step14_eq_first15, same15]
    exact t25
  have bit31aligned : (Cryptopals.MD4Path55.stepWord final 15).getLsbD 31 =
      (Cryptopals.MD4Path55.stepWord final 14).getLsbD 31 := by
    rw [step15_eq_first16, output, step14_eq_first15, same15]
    exact t31
  rw [first_ninety_seven_decompose, List.all_append]
  rw [source_first_round_reaches_first_ninety initial]
  simp [Cryptopals.MD4Path55.holds]
  exact ⟨bit25, bit26, bit28, bit18, bit29, bit25aligned,
    bit31aligned⟩

theorem first_round_conditions_match_full_path_slice :
    Cryptopals.MD4Path55.allConditions.take 97 =
      Cryptopals.MD4Path55.firstConditions0 ++
      Cryptopals.MD4Path55.firstConditions1 ++
      Cryptopals.MD4Path55.firstConditions2 ++
      Cryptopals.MD4Path55.firstConditions3 ++
      Cryptopals.MD4Path55.firstConditions4 ++
      Cryptopals.MD4Path55.firstConditions5 ++
      Cryptopals.MD4Path55.firstConditions6 := by rfl

theorem source_first_round_reaches_full_path_prefix (initial : Block) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) = true := by
  rw [first_round_conditions_match_full_path_slice]
  exact source_first_round_reaches_all_first_conditions initial

theorem a5_step_preserves_first_round_suffix (block : Block) (index steps : Nat)
    (range : 5 ≤ steps ∧ steps ≤ 16) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) steps =
    Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block steps := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split
  · rfl
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
        Cryptopals.MD4.initial block
        (Cryptopals.MD4A5Selector55.signedA5M0 block index) steps range

private theorem a5_fold_preserves_first_round_suffix (edits : List Nat)
    (block : Block) (steps : Nat) (range : 5 ≤ steps ∧ steps ≤ 16) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) steps =
    Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block steps := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial
        (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
          (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)) steps = _
      exact (ih _).trans (a5_step_preserves_first_round_suffix block index steps range)

theorem run_a5_preserves_first_round_suffix (block : Block) (steps : Nat)
    (range : 5 ≤ steps ∧ steps ≤ 16) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.runA5 block) steps =
    Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block steps := by
  unfold Cryptopals.MD4A5FullLoop55.runA5
  exact a5_fold_preserves_first_round_suffix _ block steps range

private theorem first_round_fold_eq (block : Block)
    (steps : List Nat) (state : Cryptopals.MD4.State)
    (within : ∀ step ∈ steps, step < 16) :
    steps.foldl (fun current step =>
      Cryptopals.MD4.roundStep current (step / 16) (step % 16) block) state =
    steps.foldl (fun current step =>
      Cryptopals.MD4.roundStep current 0 step block) state := by
  induction steps generalizing state with
  | nil => rfl
  | cons step rest ih =>
      have bound := within step (by simp)
      have remain : ∀ item ∈ rest, item < 16 := by
        intro item member
        exact within item (by simp [member])
      simp only [List.foldl_cons]
      have div : step / 16 = 0 := Nat.div_eq_of_lt bound
      have mod : step % 16 = step := Nat.mod_eq_of_lt bound
      rw [div, mod]
      exact ih _ remain

theorem path_step_is_first_round (block : Block) (step : Nat)
    (within : step < 16) :
    Cryptopals.MD4Path55.stepWord block step =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block (step + 1))[1] := by
  have notInitial : step ≠ 48 := by omega
  unfold Cryptopals.MD4Path55.stepWord
  rw [ite_eq_right notInitial]
  rw [Cryptopals.MD4ModificationCore.first_round_prefix_eq_foldl]
  apply congrArg (fun state : Cryptopals.MD4.State => state[1])
  apply first_round_fold_eq
  intro item member
  have bound : item < step + 1 := List.mem_range.mp member
  omega

theorem run_a5_preserves_first_round_step (block : Block) (index : Nat)
    (lower : 3 ≤ index) (upper : index ≤ 15) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A5FullLoop55.runA5 block) index =
        Cryptopals.MD4Path55.stepWord block index := by
  rw [path_step_is_first_round _ index (by omega),
    path_step_is_first_round _ index (by omega)]
  by_cases first : index = 3
  · subst index
    exact Cryptopals.MD4A6ShieldTransport55.run_a5_preserves_b1 block
  · apply congrArg (fun state : Cryptopals.MD4.State => state[1])
    exact run_a5_preserves_first_round_suffix block (index + 1) (by omega)

def firstRoundSuffix : List Cryptopals.MD4Path55.BitCondition :=
  (Cryptopals.MD4Path55.allConditions.take 97).drop 12

def a5StableCondition (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  4 ≤ condition.lhsStep ∧ condition.lhsStep ≤ 15 ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      (3 ≤ condition.rhsStep ∧ condition.rhsStep ≤ 15))

theorem first_round_suffix_a5_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ firstRoundSuffix) : a5StableCondition condition := by
  have certified : firstRoundSuffix.all
      (fun item => decide (4 ≤ item.lhsStep ∧ item.lhsStep ≤ 15 ∧
        (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (3 ≤ item.rhsStep ∧ item.rhsStep ≤ 15)))) = true := by
    decide +kernel
  simpa only [a5StableCondition, decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem a5_preserves_supported_condition (block : Block)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (supported : a5StableCondition condition) :
    Cryptopals.MD4Path55.holds
      (Cryptopals.MD4A5FullLoop55.runA5 block) condition =
        Cryptopals.MD4Path55.holds block condition := by
  obtain ⟨lhsLower, lhsUpper, rhsCases⟩ := supported
  have lhs := run_a5_preserves_first_round_step block condition.lhsStep
    (by omega) (by omega)
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4A5FullLoop55.runA5 block) condition.rhsStep).getLsbD
          condition.rhsBit =
        (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
          condition.rhsBit := by
    rcases rhsCases with initial | impossible | range
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · rw [run_a5_preserves_first_round_step block condition.rhsStep
        range.1 range.2]
  simp only [zero, ↓reduceIte, rhs]

theorem run_a5_preserves_first_round_path_suffix (block : Block)
    (ready : firstRoundSuffix.all (Cryptopals.MD4Path55.holds block) = true) :
    firstRoundSuffix.all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4A5FullLoop55.runA5 block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  rw [a5_preserves_supported_condition block condition
    (first_round_suffix_a5_stable_indices condition member)]
  exact (List.all_eq_true.mp ready) condition member

theorem source_after_a5_reaches_first_round_path_suffix (initial : Block) :
    firstRoundSuffix.all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4A5FullLoop55.runA5
          (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial))) = true := by
  apply run_a5_preserves_first_round_path_suffix
  apply List.all_eq_true.mpr
  intro condition member
  exact (List.all_eq_true.mp
    (source_first_round_reaches_full_path_prefix initial)) condition
      (List.mem_of_mem_drop member)

private theorem bit_of_same_low_eleven (left right : BitVec 32)
    (position : Nat) (within : position < 11)
    (same : left.setWidth 11 = right.setWidth 11) :
    left.getLsbD position = right.getLsbD position := by
  have bit := congrArg (fun word : BitVec 11 => word.getLsbD position) same
  simpa [BitVec.getLsbD_setWidth, within] using bit

private theorem add_high_preserves_low_bit (value delta : BitVec 32)
    (position : Nat) (within : position < 11)
    (zero : delta.setWidth 11 = 0) :
    (value + delta).getLsbD position = value.getLsbD position := by
  have low := BitVec.setWidth_add value delta (i := 11) (by decide)
  simp only [zero, add_zero] at low
  exact bit_of_same_low_eleven _ _ position within low

private theorem sub_high_preserves_low_bit (value delta : BitVec 32)
    (position : Nat) (within : position < 11)
    (zero : delta.setWidth 11 = 0) :
    (value - delta).getLsbD position = value.getLsbD position := by
  have negZero : (-delta).setWidth 11 = 0 := by
    rw [BitVec.setWidth_neg_of_le (by decide), zero]
    simp
  simpa [sub_eq_add_neg] using
    add_high_preserves_low_bit value (-delta) position within negZero

private theorem rotate_three_low_path_bit (value : BitVec 32)
    (position : Nat) (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (value.rotateLeft 3).getLsbD position =
      value.getLsbD (position - 3) := by
  rcases allowed with rfl | rfl | rfl <;> simp

private theorem forward_first_add_high_preserves_path_bit
    (a b c d word delta : BitVec 32) (position : Nat)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10)
    (zero : delta.setWidth 11 = 0) :
    (Cryptopals.MD4ModificationCore.forwardFirst a b c d
      (word + delta) 3).getLsbD position =
    (Cryptopals.MD4ModificationCore.forwardFirst a b c d
      word 3).getLsbD position := by
  have within : position - 3 < 11 := by
    rcases allowed with rfl | rfl | rfl <;> decide
  simp only [Cryptopals.MD4ModificationCore.forwardFirst]
  rw [rotate_three_low_path_bit _ position allowed,
    rotate_three_low_path_bit _ position allowed]
  simpa only [add_assoc] using
    add_high_preserves_low_bit
      (a + Cryptopals.MD4ModificationCore.choose b c d + word)
      delta (position - 3) within zero

private theorem forward_first_sub_high_preserves_path_bit
    (a b c d word delta : BitVec 32) (position : Nat)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10)
    (zero : delta.setWidth 11 = 0) :
    (Cryptopals.MD4ModificationCore.forwardFirst a b c d
      (word - delta) 3).getLsbD position =
    (Cryptopals.MD4ModificationCore.forwardFirst a b c d
      word 3).getLsbD position := by
  have within : position - 3 < 11 := by
    rcases allowed with rfl | rfl | rfl <;> decide
  simp only [Cryptopals.MD4ModificationCore.forwardFirst]
  rw [rotate_three_low_path_bit _ position allowed,
    rotate_three_low_path_bit _ position allowed]
  simpa only [sub_eq_add_neg, add_assoc] using
    sub_high_preserves_low_bit
      (a + Cryptopals.MD4ModificationCore.choose b c d + word)
      delta (position - 3) within zero

private theorem a5_delta_low_eleven (index : Nat)
    (valid : Cryptopals.MD4A5FullLoop55.a5Position index) :
    (BitVec.setWidth 11 ((1 : BitVec 32) <<< (index - 3))) = 0 := by
  simp only [Cryptopals.MD4A5FullLoop55.a5Position, List.mem_cons,
    List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals decide +kernel

private theorem a1_output_after_m0 (block : Block) (newM0 : BitVec 32) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.rewriteWord block
        ⟨0, by decide⟩ ⟨0, by decide⟩ newM0) 1)[1] =
      Cryptopals.MD4ModificationCore.forwardFirst
        Cryptopals.MD4.initial[0] Cryptopals.MD4.initial[1]
        Cryptopals.MD4.initial[2] Cryptopals.MD4.initial[3] newM0 3 := by
  change (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0
    (Cryptopals.MD4ModificationCore.rewriteWord block
      ⟨0, by decide⟩ ⟨0, by decide⟩ newM0))[1] = _
  rw [Cryptopals.MD4ModificationCore.first_round_step_output,
    Cryptopals.MD4ModificationCore.input_word_after_rewrite]
  rfl

private theorem a1_output_original (block : Block) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      block 1)[1] = Cryptopals.MD4ModificationCore.forwardFirst
        Cryptopals.MD4.initial[0] Cryptopals.MD4.initial[1]
        Cryptopals.MD4.initial[2] Cryptopals.MD4.initial[3] block[0] 3 := by
  change (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0 block)[1] = _
  rw [Cryptopals.MD4ModificationCore.first_round_step_output,
    Cryptopals.MD4ModificationCore.first_round_read block 0 (by decide)]
  rfl

theorem signed_a5_m0_preserves_a1_path_bit (block : Block)
    (index position : Nat)
    (valid : Cryptopals.MD4A5FullLoop55.a5Position index)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4ModificationCore.rewriteWord block
        ⟨0, by decide⟩ ⟨0, by decide⟩
        (Cryptopals.MD4A5Selector55.signedA5M0 block index)) 1)[1].getLsbD
          position =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 1)[1].getLsbD position := by
  rw [a1_output_after_m0, a1_output_original]
  have low := a5_delta_low_eleven index valid
  dsimp only [Cryptopals.MD4A5Selector55.signedA5M0]
  split_ifs
  · exact forward_first_sub_high_preserves_path_bit _ _ _ _ block[0] _
      position allowed low
  · exact forward_first_add_high_preserves_path_bit _ _ _ _ block[0] _
      position allowed low

theorem repair_a5_preserves_a1_path_bit (block : Block)
    (index position : Nat)
    (valid : Cryptopals.MD4A5FullLoop55.a5Position index)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5Selector55.repairA5Step block index) 1)[1].getLsbD
        position =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 1)[1].getLsbD position := by
  unfold Cryptopals.MD4A5Selector55.repairA5Step
  rw [Cryptopals.MD4PrefixRepair55.repair_m0_retains_new_first_step]
  exact signed_a5_m0_preserves_a1_path_bit block index position valid allowed

theorem a5_step_preserves_a1_path_bit (block : Block)
    (index position : Nat)
    (valid : Cryptopals.MD4A5FullLoop55.a5Position index)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index) 1)[1].getLsbD
        position =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 1)[1].getLsbD position := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split
  · rfl
  · exact repair_a5_preserves_a1_path_bit block index position valid allowed

private theorem a5_fold_preserves_a1_path_bit (edits : List Nat)
    (block : Block) (position : Nat)
    (valid : ∀ index ∈ edits, Cryptopals.MD4A5FullLoop55.a5Position index)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block) 1)[1].getLsbD
        position =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 1)[1].getLsbD position := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      have head := valid index (by simp)
      have tail : ∀ next ∈ rest,
          Cryptopals.MD4A5FullLoop55.a5Position next := by
        intro next member
        exact valid next (by simp [member])
      change (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial
          (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
            (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)) 1)[1].getLsbD
          position = _
      exact (ih _ tail).trans
        (a5_step_preserves_a1_path_bit block index position head allowed)

theorem run_a5_preserves_a1_path_bit (block : Block) (position : Nat)
    (allowed : position = 6 ∨ position = 7 ∨ position = 10) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.runA5 block) 1)[1].getLsbD position =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 1)[1].getLsbD position := by
  unfold Cryptopals.MD4A5FullLoop55.runA5
  apply a5_fold_preserves_a1_path_bit _ block position _ allowed
  intro index member
  exact member

theorem a5_step_restores_early_output (block : Block) (index : Nat)
    (step : Fin 16) (inRange : 1 ≤ step.val ∧ step.val ≤ 4) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index)
      (step.val + 1))[1] =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block (step.val + 1))[1] := by
  unfold Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
  split
  · rfl
  · simpa only [Cryptopals.MD4A5Selector55.repairA5Step] using
      Cryptopals.MD4PrefixRepair55.repair_m0_restores_next_four_outputs
        Cryptopals.MD4.initial block
        (Cryptopals.MD4A5Selector55.signedA5M0 block index) step inRange

private theorem a5_fold_restores_early_output (edits : List Nat)
    (block : Block) (step : Fin 16)
    (inRange : 1 ≤ step.val ∧ step.val ≤ 4) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (edits.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block)
      (step.val + 1))[1] =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block (step.val + 1))[1] := by
  induction edits generalizing block with
  | nil => rfl
  | cons index rest ih =>
      change (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial
          (rest.foldl Cryptopals.MD4A5FullLoop55.correctA5IfNeeded
            (Cryptopals.MD4A5FullLoop55.correctA5IfNeeded block index))
          (step.val + 1))[1] = _
      exact (ih _).trans
        (a5_step_restores_early_output block index step inRange)

theorem run_a5_restores_early_output (block : Block) (step : Fin 16)
    (inRange : 1 ≤ step.val ∧ step.val ≤ 4) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A5FullLoop55.runA5 block) (step.val + 1))[1] =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block (step.val + 1))[1] := by
  unfold Cryptopals.MD4A5FullLoop55.runA5
  exact a5_fold_restores_early_output _ block step inRange

theorem run_a5_restores_early_path_step (block : Block) (index : Nat)
    (lower : 1 ≤ index) (upper : index ≤ 3) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A5FullLoop55.runA5 block) index =
        Cryptopals.MD4Path55.stepWord block index := by
  rw [path_step_is_first_round _ index (by omega),
    path_step_is_first_round _ index (by omega)]
  simpa only using run_a5_restores_early_output block ⟨index, by omega⟩
    (by change 1 ≤ index ∧ index ≤ 4; omega)

def a5EarlyStableStepBit (step bit : Nat) : Prop :=
  (step = 0 ∧ (bit = 6 ∨ bit = 7 ∨ bit = 10)) ∨
    (1 ≤ step ∧ step ≤ 3)

def a5EarlyStableCondition (condition : Cryptopals.MD4Path55.BitCondition) :
    Prop :=
  a5EarlyStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      a5EarlyStableStepBit condition.rhsStep condition.rhsBit)

theorem early_first_a5_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ earlyFirstConditions) :
    a5EarlyStableCondition condition := by
  have certified : earlyFirstConditions.all (fun item => decide
      (((item.lhsStep = 0 ∧
          (item.lhsBit = 6 ∨ item.lhsBit = 7 ∨ item.lhsBit = 10)) ∨
        (1 ≤ item.lhsStep ∧ item.lhsStep ≤ 3)) ∧
      (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
        ((item.rhsStep = 0 ∧
          (item.rhsBit = 6 ∨ item.rhsBit = 7 ∨ item.rhsBit = 10)) ∨
        (1 ≤ item.rhsStep ∧ item.rhsStep ≤ 3))))) = true := by
    decide +kernel
  simpa only [a5EarlyStableCondition, a5EarlyStableStepBit,
    decide_eq_true_eq] using
      (List.all_eq_true.mp certified) condition member

theorem run_a5_preserves_early_step_bit (block : Block) (step bit : Nat)
    (stable : a5EarlyStableStepBit step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A5FullLoop55.runA5 block) step).getLsbD bit =
        (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  rcases stable with ⟨first, allowed⟩ | ⟨lower, upper⟩
  · rw [first, step0_eq_first1, step0_eq_first1]
    exact run_a5_preserves_a1_path_bit block bit allowed
  · rw [run_a5_restores_early_path_step block step lower upper]

theorem a5_preserves_early_condition (block : Block)
    (condition : Cryptopals.MD4Path55.BitCondition)
    (stable : a5EarlyStableCondition condition) :
    Cryptopals.MD4Path55.holds
      (Cryptopals.MD4A5FullLoop55.runA5 block) condition =
        Cryptopals.MD4Path55.holds block condition := by
  obtain ⟨lhsStable, rhsCases⟩ := stable
  have lhs := run_a5_preserves_early_step_bit block
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4A5FullLoop55.runA5 block) condition.rhsStep).getLsbD
          condition.rhsBit =
        (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
          condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact run_a5_preserves_early_step_bit block
        condition.rhsStep condition.rhsBit supported
  simp only [zero, ↓reduceIte, rhs]

theorem run_a5_preserves_early_first_path (block : Block)
    (ready : earlyFirstSatisfied block) :
    earlyFirstSatisfied (Cryptopals.MD4A5FullLoop55.runA5 block) := by
  apply List.all_eq_true.mpr
  intro condition member
  rw [a5_preserves_early_condition block condition
    (early_first_a5_stable_indices condition member)]
  exact (List.all_eq_true.mp ready) condition member

theorem source_after_a5_reaches_early_first_path (initial : Block) :
    earlyFirstSatisfied
      (Cryptopals.MD4A5FullLoop55.runA5
        (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)) := by
  exact run_a5_preserves_early_first_path _
    (source_first_round_reaches_early_first_path initial)

theorem first_round_path_decompose_at_twelve :
    Cryptopals.MD4Path55.allConditions.take 97 =
      earlyFirstConditions ++ firstRoundSuffix := by rfl

theorem source_after_a5_reaches_full_first_round_path (initial : Block) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4A5FullLoop55.runA5
          (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial))) = true := by
  rw [first_round_path_decompose_at_twelve, List.all_append]
  simp only [Bool.and_eq_true]
  exact ⟨source_after_a5_reaches_early_first_path initial,
    source_after_a5_reaches_first_round_path_suffix initial⟩

/-- The special d5 correction flips only d1 bit 13.  These are precisely the
    d1 positions referenced by the 97 first-round path conditions. -/
private theorem d5_special_keeps_d1_path_bit (block : Block) (bit : Nat)
    (allowed : bit = 6 ∨ bit = 7 ∨ bit = 10 ∨ bit = 25) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D5M1Correction55.correction block) 1).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD bit := by
  rw [step1_eq_first2, step1_eq_first2,
    Cryptopals.MD4D5M1Correction55.correction_d1_exact_bit]
  rcases allowed with rfl | rfl | rfl | rfl
  all_goals simp [Cryptopals.MD4D5M1Correction55.mask]

def d5SpecialStableStepBit (step bit : Nat) : Prop :=
  (step < 16 ∧ step ≠ 1) ∨
    (step = 1 ∧ (bit = 6 ∨ bit = 7 ∨ bit = 10 ∨ bit = 25))

def d5SpecialStableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  d5SpecialStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      d5SpecialStableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_d5_special_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    d5SpecialStableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        (((item.lhsStep < 16 ∧ item.lhsStep ≠ 1) ∨
          (item.lhsStep = 1 ∧
            (item.lhsBit = 6 ∨ item.lhsBit = 7 ∨
              item.lhsBit = 10 ∨ item.lhsBit = 25))) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          ((item.rhsStep < 16 ∧ item.rhsStep ≠ 1) ∨
            (item.rhsStep = 1 ∧
              (item.rhsBit = 6 ∨ item.rhsBit = 7 ∨
                item.rhsBit = 10 ∨ item.rhsBit = 25)))))) = true := by
    decide +kernel
  simpa only [d5SpecialStableCondition, d5SpecialStableStepBit,
    decide_eq_true_eq] using (List.all_eq_true.mp certified) condition member

theorem d5_special_preserves_path_step_bit (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (step bit : Nat) (stable : d5SpecialStableStepBit step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D5M1Correction55.correction block) step).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  rcases stable with ⟨within, other⟩ | ⟨rfl, allowed⟩
  · rw [path_step_is_first_round _ step within,
      path_step_is_first_round _ step within]
    exact congrArg (fun word : BitVec 32 => word.getLsbD bit)
      (Cryptopals.MD4D5M1Correction55.correction_replays_other_first_round_outputs
        block guards ⟨step, within⟩ other)
  · exact d5_special_keeps_d1_path_bit block bit allowed

theorem d5_special_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5M1Correction55.correction block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_d5_special_stable_indices condition member
  have lhs := d5_special_preserves_path_step_bit block guards
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4D5M1Correction55.correction block)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact d5_special_preserves_path_step_bit block guards
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem d5_special_if_needed_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded block)) = true := by
  by_cases met : Cryptopals.MD4D5HighLoop55.bit18TargetMet block
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met] using ready
  · simpa [Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded, met] using
      d5_special_preserves_first_round_path block guards ready

theorem source_after_d5_special_reaches_full_first_round_path (initial : Block) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.correctBit18IfNeeded
          (Cryptopals.MD4A5FullLoop55.runA5
            (Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial)))) = true := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  have prepared :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first
      (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards initial).1
  exact d5_special_if_needed_preserves_first_round_path _ prepared.1
    (source_after_a5_reaches_full_first_round_path initial)

private theorem d5_high_keeps_a2_path_bit (block : Block)
    (index bit : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (allowed : bit = 7 ∨ bit = 10 ∨ bit = 13 ∨ bit = 18 ∨
      bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 25) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) 4).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block 4).getLsbD bit := by
  rw [path_step_is_first_round _ 4 (by decide),
    path_step_is_first_round _ 4 (by decide),
    Cryptopals.MD4D5HighLoop55.repair_high_toggles_a2 block index valid]
  simp only [Cryptopals.MD4D5HighLoop55.highPosition,
    List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl
  all_goals rcases allowed with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp

def d5HighStableStepBit (step bit : Nat) : Prop :=
  (step < 16 ∧ step ≠ 4) ∨
    (step = 4 ∧ (bit = 7 ∨ bit = 10 ∨ bit = 13 ∨ bit = 18 ∨
      bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 25))

def d5HighStableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  d5HighStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      d5HighStableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_d5_high_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    d5HighStableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        (((item.lhsStep < 16 ∧ item.lhsStep ≠ 4) ∨
          (item.lhsStep = 4 ∧
            (item.lhsBit = 7 ∨ item.lhsBit = 10 ∨ item.lhsBit = 13 ∨
              item.lhsBit = 18 ∨ item.lhsBit = 19 ∨ item.lhsBit = 20 ∨
              item.lhsBit = 21 ∨ item.lhsBit = 25))) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          ((item.rhsStep < 16 ∧ item.rhsStep ≠ 4) ∨
            (item.rhsStep = 4 ∧
              (item.rhsBit = 7 ∨ item.rhsBit = 10 ∨ item.rhsBit = 13 ∨
                item.rhsBit = 18 ∨ item.rhsBit = 19 ∨ item.rhsBit = 20 ∨
                item.rhsBit = 21 ∨ item.rhsBit = 25)))))) = true := by
    decide +kernel
  simpa only [d5HighStableCondition, d5HighStableStepBit,
    decide_eq_true_eq] using (List.all_eq_true.mp certified) condition member

theorem d5_high_preserves_path_step_bit (block : Block)
    (index step bit : Nat)
    (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (stable : d5HighStableStepBit step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D5HighLoop55.repairHighStep block index) step).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  rcases stable with ⟨within, other⟩ | ⟨rfl, allowed⟩
  · rw [path_step_is_first_round _ step within,
      path_step_is_first_round _ step within]
    exact congrArg (fun word : BitVec 32 => word.getLsbD bit)
      (Cryptopals.MD4D5HighLoop55.repair_high_preserves_other_first_round_output
        block index ⟨step, within⟩ other)
  · exact d5_high_keeps_a2_path_bit block index bit valid allowed

theorem d5_high_preserves_first_round_path (block : Block)
    (index : Nat) (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.repairHighStep block index)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_d5_high_stable_indices condition member
  have lhs := d5_high_preserves_path_step_bit block index
    condition.lhsStep condition.lhsBit valid lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4D5HighLoop55.repairHighStep block index)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact d5_high_preserves_path_step_bit block index
        condition.rhsStep condition.rhsBit valid supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem d5_high_if_needed_preserves_first_round_path (block : Block)
    (index : Nat) (valid : Cryptopals.MD4D5HighLoop55.highPosition index)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.repairHighIfNeeded block index)) = true := by
  by_cases met : Cryptopals.MD4D5HighLoop55.highTargetMet block index
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met] using ready
  · simpa [Cryptopals.MD4D5HighLoop55.repairHighIfNeeded, met] using
      d5_high_preserves_first_round_path block index valid ready

theorem d5_high_loop_preserves_first_round_path (block : Block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.runHighD5 block)) = true := by
  simp only [Cryptopals.MD4D5HighLoop55.runHighD5,
    List.foldl_cons, List.foldl_nil]
  exact d5_high_if_needed_preserves_first_round_path _ 31
    (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
    (d5_high_if_needed_preserves_first_round_path _ 28
      (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
      (d5_high_if_needed_preserves_first_round_path _ 26
        (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
        (d5_high_if_needed_preserves_first_round_path block 25
          (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide) ready)))

theorem d5_complete_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D5HighLoop55.runCompleteD5 block)) = true := by
  unfold Cryptopals.MD4D5HighLoop55.runCompleteD5
  exact d5_high_loop_preserves_first_round_path _
    (d5_special_if_needed_preserves_first_round_path block guards ready)

theorem source_after_d5_reaches_full_first_round_path (initial : Block) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)) = true := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  have prepared :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first
      (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards initial).1
  exact d5_complete_preserves_first_round_path _ prepared.1
    (source_after_a5_reaches_full_first_round_path initial)

/-- The low C5 m5 edits change only d2 bit 16 or 17.  The first-round
    checker reads these eight other positions of d2. -/
theorem c5_low_correction_preserves_d2_path_bit (block : Block)
    (edit position : Nat) (low : edit = 25 ∨ edit = 26)
    (used : position = 12 ∨ position = 13 ∨ position = 14 ∨
      position = 18 ∨ position = 19 ∨ position = 20 ∨
      position = 21 ∨ position = 25)
    (ready : Cryptopals.MD4C5LowLoop55.guards block
      (if edit = 25 then (9#5) else (10#5))) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5M6Fallback55.correction block
        (if edit = 25 then (9#5) else (10#5))) 5).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD position := by
  let bit : BitVec 5 := if edit = 25 then (9#5) else (10#5)
  have d2Output :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[1] =
      Cryptopals.MD4ModificationCore.forwardFirst
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 5)[0]
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 5)[1]
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 5)[2]
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 5)[3] block[5] 7 := by
    change (Cryptopals.MD4.roundStep
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 5) 0 5 block)[1] = _
    rw [Cryptopals.MD4ModificationCore.first_round_step_output]
    simp [Cryptopals.MD4ModificationCore.inputWord,
      Cryptopals.MD4.wordIndex, Cryptopals.MD4.shift]
  have zero :
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[1] &&&
          Cryptopals.MD4C5M5Correction55.stateMask bit = 0 := by
    rw [d2Output]
    exact ready.1
  rw [path_step_is_first_round _ 5 (by decide),
    path_step_is_first_round _ 5 (by decide),
    Cryptopals.MD4C5M6Fallback55.correction_d2_exact_bit block bit zero,
    Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zero]
  rcases low with rfl | rfl
  all_goals rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp [bit, Cryptopals.MD4C5M5Correction55.stateMask]

def c5LowStableStepBit (step bit : Nat) : Prop :=
  (step < 16 ∧ step ≠ 5) ∨
    (step = 5 ∧ (bit = 12 ∨ bit = 13 ∨ bit = 14 ∨
      bit = 18 ∨ bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 25))

def c5LowStableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  c5LowStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      c5LowStableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_c5_low_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    c5LowStableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        (((item.lhsStep < 16 ∧ item.lhsStep ≠ 5) ∨
          (item.lhsStep = 5 ∧
            (item.lhsBit = 12 ∨ item.lhsBit = 13 ∨ item.lhsBit = 14 ∨
              item.lhsBit = 18 ∨ item.lhsBit = 19 ∨ item.lhsBit = 20 ∨
              item.lhsBit = 21 ∨ item.lhsBit = 25))) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          ((item.rhsStep < 16 ∧ item.rhsStep ≠ 5) ∨
            (item.rhsStep = 5 ∧
              (item.rhsBit = 12 ∨ item.rhsBit = 13 ∨ item.rhsBit = 14 ∨
                item.rhsBit = 18 ∨ item.rhsBit = 19 ∨ item.rhsBit = 20 ∨
                item.rhsBit = 21 ∨ item.rhsBit = 25)))))) = true := by
    decide +kernel
  simpa only [c5LowStableCondition, c5LowStableStepBit,
    decide_eq_true_eq] using (List.all_eq_true.mp certified) condition member

theorem c5_low_correction_preserves_path_step_bit (block : Block)
    (edit step position : Nat) (low : edit = 25 ∨ edit = 26)
    (ready : Cryptopals.MD4C5LowLoop55.guards block
      (if edit = 25 then (9#5) else (10#5)))
    (stable : c5LowStableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5M6Fallback55.correction block
        (if edit = 25 then (9#5) else (10#5))) step).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  rcases stable with ⟨within, other⟩ | ⟨rfl, used⟩
  · rw [path_step_is_first_round _ step within,
      path_step_is_first_round _ step within]
    exact congrArg (fun word : BitVec 32 => word.getLsbD position)
      (Cryptopals.MD4C5M6Fallback55.correction_replays_other_first_round_outputs
        block (if edit = 25 then (9#5) else (10#5)) ready
        ⟨step, within⟩ other)
  · exact c5_low_correction_preserves_d2_path_bit
      block edit position low used ready

theorem c5_low_correction_preserves_first_round_path (block : Block)
    (edit : Nat) (low : edit = 25 ∨ edit = 26)
    (guards : Cryptopals.MD4C5LowLoop55.guards block
      (if edit = 25 then (9#5) else (10#5)))
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5M6Fallback55.correction block
          (if edit = 25 then (9#5) else (10#5)))) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c5_low_stable_indices condition member
  have lhs := c5_low_correction_preserves_path_step_bit block edit
    condition.lhsStep condition.lhsBit low guards lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C5M6Fallback55.correction block
          (if edit = 25 then (9#5) else (10#5)))
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c5_low_correction_preserves_path_step_bit block edit
        condition.rhsStep condition.rhsBit low guards supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c5_checked25_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct25Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C5LowLoop55.correct25Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact c5_low_correction_preserves_first_round_path block 25
      (Or.inl rfl) guards ready

theorem c5_checked26_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4C5LowLoop55.correct26Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C5LowLoop55.correct26Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact c5_low_correction_preserves_first_round_path block 26
      (Or.inr rfl) guards ready

theorem c5_checked_low_preserves_first_round_path
    (block after25 after26 : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked block = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds after26) = true :=
  c5_checked26_preserves_first_round_path after25 after26 second
    (c5_checked25_preserves_first_round_path block after25 first ready)

theorem source_after_low_c5_reaches_full_first_round_path (initial : Block) :
    ∃ after25 after26 : Block,
      Cryptopals.MD4C5LowLoop55.correct25Checked
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) = some after25 ∧
      Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds after26) = true := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨after25, after26, _, first, second, _, _⟩ := stages
  exact ⟨after25, after26, first, second,
    c5_checked_low_preserves_first_round_path _ after25 after26 first second
      (source_after_d5_reaches_full_first_round_path initial)⟩

private theorem c5_bit28_preserves_c4_path_bit (block : Block) (bit : Nat)
    (guards : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (used : bit = 18 ∨ bit = 22 ∨ bit = 25 ∨ bit = 26 ∨
      bit = 28 ∨ bit = 29 ∨ bit = 31) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5Bit29Correction55.correction block) 14).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD bit := by
  rw [path_step_is_first_round _ 14 (by decide),
    path_step_is_first_round _ 14 (by decide),
    Cryptopals.MD4C5Bit32Correction55.c4_trace,
    Cryptopals.MD4C5Bit32Correction55.c4_trace,
    Cryptopals.MD4C5Bit29Correction55.correction_c4_step block guards,
    Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ guards.1]
  rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp [Cryptopals.MD4C5Bit29Correction55.mask19]

def c5Bit28StableStepBit (step bit : Nat) : Prop :=
  (step < 14) ∨
    (step = 14 ∧ (bit = 18 ∨ bit = 22 ∨ bit = 25 ∨ bit = 26 ∨
      bit = 28 ∨ bit = 29 ∨ bit = 31)) ∨ step = 15

def c5Bit28StableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  c5Bit28StableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      c5Bit28StableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_c5_bit28_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    c5Bit28StableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep < 14 ∨
          (item.lhsStep = 14 ∧
            (item.lhsBit = 18 ∨ item.lhsBit = 22 ∨ item.lhsBit = 25 ∨
              item.lhsBit = 26 ∨ item.lhsBit = 28 ∨ item.lhsBit = 29 ∨
              item.lhsBit = 31)) ∨ item.lhsStep = 15) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep < 14 ∨
            (item.rhsStep = 14 ∧
              (item.rhsBit = 18 ∨ item.rhsBit = 22 ∨ item.rhsBit = 25 ∨
                item.rhsBit = 26 ∨ item.rhsBit = 28 ∨ item.rhsBit = 29 ∨
                item.rhsBit = 31)) ∨ item.rhsStep = 15)))) = true := by
    decide +kernel
  simpa only [c5Bit28StableCondition, c5Bit28StableStepBit,
    decide_eq_true_eq] using (List.all_eq_true.mp certified) condition member

theorem c5_bit28_preserves_path_step_bit (block : Block)
    (guards : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (step bit : Nat) (stable : c5Bit28StableStepBit step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5Bit29Correction55.correction block) step).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  rcases stable with early | ⟨rfl, used⟩ | last
  · rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    have same : Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit29Correction55.correction block) (step + 1) =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block (step + 1) := by
      simpa only [Cryptopals.MD4C5Bit29Correction55.correction] using
        (Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
          Cryptopals.MD4.initial block ⟨14, by decide⟩
          (block[14] + ((1 : BitVec 32) <<< 8)) (step + 1) (by
            change step + 1 ≤ 14; omega))
    rw [same]
  · exact c5_bit28_preserves_c4_path_bit block bit guards used
  · rw [last, path_step_is_first_round _ 15 (by decide),
      path_step_is_first_round _ 15 (by decide)]
    exact congrArg (fun word : BitVec 32 => word.getLsbD bit)
      ((Cryptopals.MD4C5Bit29Correction55.correction_trace block guards).1)

theorem c5_bit28_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4C5Bit29Correction55.prepared block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5Bit29Correction55.correction block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c5_bit28_stable_indices condition member
  have lhs := c5_bit28_preserves_path_step_bit block guards
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C5Bit29Correction55.correction block)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c5_bit28_preserves_path_step_bit block guards
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c5_checked28_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4C5LowTo28.correct28Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C5LowTo28.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact c5_bit28_preserves_first_round_path block guards ready

theorem source_after_c5_bit28_reaches_full_first_round_path (initial : Block) :
    ∃ after28 : Block,
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds after28) = true ∧
      ∃ after25 after26 : Block,
        Cryptopals.MD4C5LowLoop55.correct25Checked
          (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) =
            some after25 ∧
        Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
        Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28 := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨after25, after26, after28, first, second, third, _⟩ := stages
  exact ⟨after28,
    c5_checked28_preserves_first_round_path after26 after28 third
      (c5_checked_low_preserves_first_round_path _ after25 after26
        first second (source_after_d5_reaches_full_first_round_path initial)),
    after25, after26, first, second, third⟩

private theorem c5_m8_keeps_a3_path_bit (block : Block)
    (edit : BitVec 5) (position : Nat)
    (choice : edit = (20#5) ∨ edit = (21#5))
    (used : position = 12 ∨ position = 13 ∨ position = 14 ∨
      position = 16 ∨ position = 18 ∨ position = 19 ∨
      position = 20 ∨ position = 21 ∨ position = 22 ∨
      position = 25 ∨ position = 29) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5M8Correction55.corrected block edit) 8).getLsbD
        position =
    (Cryptopals.MD4Path55.stepWord block 8).getLsbD position := by
  rw [path_step_is_first_round _ 8 (by decide),
    path_step_is_first_round _ 8 (by decide),
    Cryptopals.MD4C5M8Correction55.corrected_a3_exact_bit]
  rcases choice with rfl | rfl
  all_goals rcases used with rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl
  all_goals simp

def c5M8StableStepBit (step bit : Nat) : Prop :=
  (step < 16 ∧ step ≠ 8) ∨
    (step = 8 ∧ (bit = 12 ∨ bit = 13 ∨ bit = 14 ∨ bit = 16 ∨
      bit = 18 ∨ bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 22 ∨
      bit = 25 ∨ bit = 29))

def c5M8StableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  c5M8StableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      c5M8StableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_c5_m8_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    c5M8StableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        (((item.lhsStep < 16 ∧ item.lhsStep ≠ 8) ∨
          (item.lhsStep = 8 ∧
            (item.lhsBit = 12 ∨ item.lhsBit = 13 ∨ item.lhsBit = 14 ∨
              item.lhsBit = 16 ∨ item.lhsBit = 18 ∨ item.lhsBit = 19 ∨
              item.lhsBit = 20 ∨ item.lhsBit = 21 ∨ item.lhsBit = 22 ∨
              item.lhsBit = 25 ∨ item.lhsBit = 29))) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          ((item.rhsStep < 16 ∧ item.rhsStep ≠ 8) ∨
            (item.rhsStep = 8 ∧
              (item.rhsBit = 12 ∨ item.rhsBit = 13 ∨ item.rhsBit = 14 ∨
                item.rhsBit = 16 ∨ item.rhsBit = 18 ∨ item.rhsBit = 19 ∨
                item.rhsBit = 20 ∨ item.rhsBit = 21 ∨ item.rhsBit = 22 ∨
                item.rhsBit = 25 ∨ item.rhsBit = 29)))))) = true := by
    decide +kernel
  simpa only [c5M8StableCondition, c5M8StableStepBit,
    decide_eq_true_eq] using (List.all_eq_true.mp certified) condition member

theorem c5_m8_preserves_path_step_bit (block : Block)
    (edit : BitVec 5) (choice : edit = (20#5) ∨ edit = (21#5))
    (step position : Nat) (stable : c5M8StableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5M8Correction55.corrected block edit) step).getLsbD
        position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  rcases stable with ⟨within, other⟩ | ⟨rfl, used⟩
  · rw [path_step_is_first_round _ step within,
      path_step_is_first_round _ step within]
    exact congrArg (fun word : BitVec 32 => word.getLsbD position)
      (Cryptopals.MD4C5M8Correction55.corrected_replays_other_first_round_output
        block edit ⟨step, within⟩ other)
  · exact c5_m8_keeps_a3_path_bit block edit position choice used

theorem c5_m8_preserves_first_round_path (block : Block)
    (edit : BitVec 5) (choice : edit = (20#5) ∨ edit = (21#5))
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5M8Correction55.corrected block edit)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c5_m8_stable_indices condition member
  have lhs := c5_m8_preserves_path_step_bit block edit choice
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C5M8Correction55.corrected block edit)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c5_m8_preserves_path_step_bit block edit choice
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c5_m8_correct29_preserves_first_round_path (block : Block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5M8Loop55.correct29IfNeeded block)) = true := by
  by_cases met : Cryptopals.MD4C5M8Loop55.bit29Met block
  · simpa [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met] using ready
  · simpa [Cryptopals.MD4C5M8Loop55.correct29IfNeeded, met] using
      c5_m8_preserves_first_round_path block (20#5) (Or.inl rfl) ready

theorem c5_m8_correct30_preserves_first_round_path (block : Block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5M8Loop55.correct30IfNeeded block)) = true := by
  by_cases set : Cryptopals.MD4C5M8Loop55.bit30Set block
  · simpa [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, set] using ready
  · simpa [Cryptopals.MD4C5M8Loop55.correct30IfNeeded, set] using
      c5_m8_preserves_first_round_path block (21#5) (Or.inr rfl) ready

theorem c5_signed_m8_tail_preserves_first_round_path (block : Block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5M8Loop55.runSignedM8Tail block)) = true := by
  unfold Cryptopals.MD4C5M8Loop55.runSignedM8Tail
  exact c5_m8_correct30_preserves_first_round_path _
    (c5_m8_correct29_preserves_first_round_path block ready)

theorem source_after_c5_signed_m8_tail_reaches_full_first_round_path
    (initial : Block) :
    ∃ after28 : Block,
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds
          (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28)) = true ∧
      ∃ after25 after26 : Block,
        Cryptopals.MD4C5LowLoop55.correct25Checked
          (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) =
            some after25 ∧
        Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
        Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28 := by
  obtain ⟨after28, ready, after25, after26, first, second, third⟩ :=
    source_after_c5_bit28_reaches_full_first_round_path initial
  exact ⟨after28, c5_signed_m8_tail_preserves_first_round_path after28 ready,
    after25, after26, first, second, third⟩

private theorem c5_table3_preserves_c4_path_bit (block : Block) (bit : Nat)
    (prepared : Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block)
    (used : bit = 18 ∨ bit = 22 ∨ bit = 25 ∨ bit = 26 ∨
      bit = 28 ∨ bit = 29 ∨ bit = 31) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5Bit32Correction55.table3Correction block) 14).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block 14).getLsbD bit := by
  dsimp only [Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock,
    Cryptopals.MD4C5Bit32Correction55.table3Prepared] at prepared
  rw [path_step_is_first_round _ 14 (by decide),
    path_step_is_first_round _ 14 (by decide),
    Cryptopals.MD4C5Bit32Correction55.c4_trace,
    Cryptopals.MD4C5Bit32Correction55.c4_trace,
    Cryptopals.MD4C5Bit32Correction55.correction_c4 block prepared.1,
    Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ prepared.1]
  rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp [Cryptopals.MD4C5Bit32Correction55.mask21]

theorem c5_table3_preserves_path_step_bit (block : Block)
    (prepared : Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block)
    (step bit : Nat) (stable : c5Bit28StableStepBit step bit) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C5Bit32Correction55.table3Correction block) step).getLsbD bit =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD bit := by
  rcases stable with early | ⟨rfl, used⟩ | last
  · rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    have same : Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial
          (Cryptopals.MD4C5Bit32Correction55.table3Correction block) (step + 1) =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block (step + 1) := by
      simpa only [Cryptopals.MD4C5Bit32Correction55.table3Correction] using
        (Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
          Cryptopals.MD4.initial block ⟨14, by decide⟩
          (block[14] + ((1 : BitVec 32) <<< 10)) (step + 1) (by
            change step + 1 ≤ 14; omega))
    rw [same]
  · exact c5_table3_preserves_c4_path_bit block bit prepared used
  · rw [last, path_step_is_first_round _ 15 (by decide),
      path_step_is_first_round _ 15 (by decide)]
    exact congrArg (fun word : BitVec 32 => word.getLsbD bit)
      ((Cryptopals.MD4C5Bit32Correction55.correction_trace block prepared).1)

theorem c5_table3_preserves_first_round_path (block : Block)
    (prepared : Cryptopals.MD4C5Bit32Correction55.table3PreparedBlock block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C5Bit32Correction55.table3Correction block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c5_bit28_stable_indices condition member
  have lhs := c5_table3_preserves_path_step_bit block prepared
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C5Bit32Correction55.table3Correction block)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c5_table3_preserves_path_step_bit block prepared
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c5_checked31_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4C5M14Tail55.correct31Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C5M14Tail55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact c5_table3_preserves_first_round_path block guards ready

theorem source_after_complete_c5_reaches_full_first_round_path
    (initial : Block) :
    ∃ afterC5 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) afterC5 ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds afterC5) = true := by
  obtain ⟨afterC5, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨after25, after26, after28, first, second, third, fourth⟩ := stages
  have after28Ready := c5_checked28_preserves_first_round_path after26 after28
    third (c5_checked_low_preserves_first_round_path _ after25 after26
      first second (source_after_d5_reaches_full_first_round_path initial))
  exact ⟨afterC5, ⟨after25, after26, after28, first, second, third, fourth⟩,
    c5_checked31_preserves_first_round_path _ afterC5 fourth
      (c5_signed_m8_tail_preserves_first_round_path after28 after28Ready)⟩

theorem step12_eq_first16_a (block : Block) :
    Cryptopals.MD4Path55.stepWord block 12 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16)[0] := by
  have expansion := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 12
  have output := congrArg (fun state : Cryptopals.MD4.State => state[0]) expansion
  simpa only [step12_eq_first13, Nat.reduceAdd,
    Cryptopals.MD4StateShift55.shift_four_first] using output.symm

theorem step13_eq_first16_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 13 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16)[3] := by
  have expansion := Cryptopals.MD4StateShift55.first_four_expansion
    Cryptopals.MD4.initial block 12
  have output := congrArg (fun state : Cryptopals.MD4.State => state[3]) expansion
  simpa only [step13_eq_first14, Nat.reduceAdd, shift_four_second] using
    output.symm

/-- Relate the path checker's numbered operations to the source-order
    second-round prefix used by the correction proofs. -/
theorem step22_eq_second7 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 22 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 7)[1] := by
  rfl

theorem step21_eq_second6 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 21 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 6)[1] := by
  rfl

theorem step18_eq_second3 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 18 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 3)[1] := by
  rfl

theorem step17_eq_second2 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 2)[1] := by
  rfl

theorem step16_eq_second1 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 16 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 1)[1] := by
  rfl

private theorem shift_contains_b (state : Cryptopals.MD4.State)
    (output : BitVec 32) :
    (Cryptopals.MD4StateShift55.shiftState state output)[2] = state[1] := by rfl

theorem step14_eq_first16_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 14 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16)[2] := by
  calc
    Cryptopals.MD4Path55.stepWord block 14 =
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 15)[1] := by rfl
    _ = (Cryptopals.MD4StateShift55.shiftState
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial block 15)
          (Cryptopals.MD4ModificationCore.firstRoundPrefix
            Cryptopals.MD4.initial block 16)[1])[2] :=
              (shift_contains_b _ _).symm
    _ = (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 16)[2] := by
            exact congrArg (fun state : Cryptopals.MD4.State => state[2])
              (Cryptopals.MD4StateShift55.first_prefix_succ_is_shift
                Cryptopals.MD4.initial block 15).symm

theorem step15_eq_first16_b (block : Block) :
    Cryptopals.MD4Path55.stepWord block 15 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16)[1] := by rfl

theorem rejoined_first_round_preserves_last_four_steps (before after : Block)
    (same : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 16)
    (step : Nat) (last : 12 ≤ step ∧ step < 16) :
    Cryptopals.MD4Path55.stepWord after step =
      Cryptopals.MD4Path55.stepWord before step := by
  have cases : step = 12 ∨ step = 13 ∨ step = 14 ∨ step = 15 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · rw [step12_eq_first16_a, step12_eq_first16_a, same]
  · rw [step13_eq_first16_d, step13_eq_first16_d, same]
  · rw [step14_eq_first16_c, step14_eq_first16_c, same]
  · rw [step15_eq_first16_b, step15_eq_first16_b, same]

def b5StableStepBit (step bit : Nat) : Prop :=
  step < 10 ∨
    (step = 10 ∧ (bit = 16 ∨ bit = 19 ∨ bit = 20 ∨ bit = 21 ∨
      bit = 22 ∨ bit = 25 ∨ bit = 29 ∨ bit = 31)) ∨
    (step = 11 ∧ (bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 22 ∨
      bit = 25 ∨ bit = 26 ∨ bit = 28 ∨ bit = 29 ∨ bit = 31)) ∨
    (12 ≤ step ∧ step < 16)

def b5StableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  b5StableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      b5StableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_b5_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    b5StableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep < 10 ∨
          (item.lhsStep = 10 ∧
            (item.lhsBit = 16 ∨ item.lhsBit = 19 ∨ item.lhsBit = 20 ∨
              item.lhsBit = 21 ∨ item.lhsBit = 22 ∨ item.lhsBit = 25 ∨
              item.lhsBit = 29 ∨ item.lhsBit = 31)) ∨
          (item.lhsStep = 11 ∧
            (item.lhsBit = 19 ∨ item.lhsBit = 20 ∨ item.lhsBit = 21 ∨
              item.lhsBit = 22 ∨ item.lhsBit = 25 ∨ item.lhsBit = 26 ∨
              item.lhsBit = 28 ∨ item.lhsBit = 29 ∨ item.lhsBit = 31)) ∨
          (12 ≤ item.lhsStep ∧ item.lhsStep < 16)) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep < 10 ∨
            (item.rhsStep = 10 ∧
              (item.rhsBit = 16 ∨ item.rhsBit = 19 ∨ item.rhsBit = 20 ∨
                item.rhsBit = 21 ∨ item.rhsBit = 22 ∨ item.rhsBit = 25 ∨
                item.rhsBit = 29 ∨ item.rhsBit = 31)) ∨
            (item.rhsStep = 11 ∧
              (item.rhsBit = 19 ∨ item.rhsBit = 20 ∨ item.rhsBit = 21 ∨
                item.rhsBit = 22 ∨ item.rhsBit = 25 ∨ item.rhsBit = 26 ∨
                item.rhsBit = 28 ∨ item.rhsBit = 29 ∨ item.rhsBit = 31)) ∨
            (12 ≤ item.rhsStep ∧ item.rhsStep < 16))))) = true := by
    decide +kernel
  simpa only [b5StableCondition, b5StableStepBit, decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem b5_preserves_first_round_path_of_traces (before after : Block)
    (early : ∀ step, step < 10 →
      Cryptopals.MD4Path55.stepWord after step =
        Cryptopals.MD4Path55.stepWord before step)
    (c3 : ∀ bit, (bit = 16 ∨ bit = 19 ∨ bit = 20 ∨ bit = 21 ∨
      bit = 22 ∨ bit = 25 ∨ bit = 29 ∨ bit = 31) →
      (Cryptopals.MD4Path55.stepWord after 10).getLsbD bit =
        (Cryptopals.MD4Path55.stepWord before 10).getLsbD bit)
    (b3 : ∀ bit, (bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 22 ∨
      bit = 25 ∨ bit = 26 ∨ bit = 28 ∨ bit = 29 ∨ bit = 31) →
      (Cryptopals.MD4Path55.stepWord after 11).getLsbD bit =
        (Cryptopals.MD4Path55.stepWord before 11).getLsbD bit)
    (rejoined : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 16)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds before) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds after) = true := by
  have stable (step bit : Nat) (used : b5StableStepBit step bit) :
      (Cryptopals.MD4Path55.stepWord after step).getLsbD bit =
        (Cryptopals.MD4Path55.stepWord before step).getLsbD bit := by
    rcases used with first | ⟨rfl, c3Used⟩ | ⟨rfl, b3Used⟩ | last
    · rw [early step first]
    · exact c3 bit c3Used
    · exact b3 bit b3Used
    · rw [rejoined_first_round_preserves_last_four_steps before after
        rejoined step last]
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ := first_round_b5_stable_indices condition member
  have lhs := stable condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord after condition.rhsStep).getLsbD
        condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord before condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact stable condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem b5_bit28_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4B5M10Bit28Correction55.m10Guards28 block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4B5M10Bit28Correction55.m10Correction28 block)) = true := by
  apply b5_preserves_first_round_path_of_traces block _ ?_ ?_ ?_ ?_ ready
  · intro step early
    rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    unfold Cryptopals.MD4B5M10Bit28Correction55.m10Correction28
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨14, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 14; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨12, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 12; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨10, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 10; omega)]
  · intro bit used
    rw [path_step_is_first_round _ 10 (by decide),
      path_step_is_first_round _ 10 (by decide),
      Cryptopals.MD4B5Ordered55.correction28_c3_trace block guards]
    have zero : (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[1] &&&
          Cryptopals.MD4B5M10Bit28Correction55.mask15 = 0 := by
      have h := guards.1
      rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace] at h
      exact h
    rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zero]
    rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals simp [Cryptopals.MD4B5M10Bit28Correction55.mask15]
  · intro bit _
    rw [path_step_is_first_round _ 11 (by decide),
      path_step_is_first_round _ 11 (by decide),
      Cryptopals.MD4B5Ordered55.correction28_b3_trace block guards]
  · exact Cryptopals.MD4B5M10Bit28Correction55.m10_correction28_rejoins_first_round
      block guards

theorem b5_checked28_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct28Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4B5Ordered55.correct28Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact b5_bit28_preserves_first_round_path block guards ready

theorem b5_bit29_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4B5M11Production55.m11Guards block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4B5M11Production55.m11Correction block)) = true := by
  apply b5_preserves_first_round_path_of_traces block _ ?_ ?_ ?_ ?_ ready
  · intro step early
    rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    unfold Cryptopals.MD4B5M11Production55.m11Correction
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨15, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 15; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨12, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 12; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨11, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 11; omega)]
  · intro bit _
    rw [path_step_is_first_round _ 10 (by decide),
      path_step_is_first_round _ 10 (by decide),
      Cryptopals.MD4B5Ordered55.correction29_c3_trace]
  · intro bit used
    rw [path_step_is_first_round _ 11 (by decide),
      path_step_is_first_round _ 11 (by decide),
      Cryptopals.MD4B5Ordered55.correction29_b3_trace block guards]
    have zero : (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 12)[1] &&&
          Cryptopals.MD4B5BitCorrection55.mask16 = 0 := by
      have h := guards.1
      rw [Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace] at h
      exact h
    rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zero]
    rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals simp [Cryptopals.MD4B5BitCorrection55.mask16]
  · exact Cryptopals.MD4B5M11Production55.m11_correction_rejoins_first_round
      block guards

theorem b5_checked29_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct29Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4B5Ordered55.correct29Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact b5_bit29_preserves_first_round_path block guards ready

theorem b5_high_c3_trace (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Correction55.m10Correction block) 11)[1] =
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      block 11)[1] + Cryptopals.MD4B5BitCorrection55.mask18 := by
  have prior := Cryptopals.MD4B5M10Correction55.m10_correction_preserves_prefix10
    block
  have w10 : (Cryptopals.MD4B5M10Correction55.m10Correction block)[10] =
      block[10] + ((1 : BitVec 32) <<< 7) := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨10, by decide⟩
  have c3Zero := guards.1
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace,
    prior, w10]
  simpa only [Cryptopals.MD4B5M10Correction55.localC3] using
    Cryptopals.MD4B5M10Correction55.c3_increment_from_m10
      _ _ _ _ block[10] c3Zero

theorem b5_high_b3_trace (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block) :
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4B5M10Correction55.m10Correction block) 12)[1] =
    (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      block 12)[1] := by
  have prior := Cryptopals.MD4B5M10Correction55.m10_correction_preserves_prefix10
    block
  have w10 : (Cryptopals.MD4B5M10Correction55.m10Correction block)[10] =
      block[10] + ((1 : BitVec 32) <<< 7) := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨10, by decide⟩
  have w11 : (Cryptopals.MD4B5M10Correction55.m10Correction block)[11] =
      block[11] := by
    simpa using Cryptopals.MD4B5M10Correction55.m10_correction_word
      block ⟨11, by decide⟩
  unfold Cryptopals.MD4B5M10Correction55.m10Guards at guards
  obtain ⟨c3Zero, equal, _, _⟩ := guards
  rw [← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    ← Cryptopals.MD4B5FirstRoundBridge55.local_b3_trace,
    prior, w10, w11]
  simp only [Cryptopals.MD4B5M10Correction55.localB3,
    Cryptopals.MD4B5M10Correction55.localC3]
  rw [Cryptopals.MD4B5M10Correction55.c3_increment_from_m10
    _ _ _ _ block[10] c3Zero]
  exact Cryptopals.MD4B5M10Correction55.b3_shielded
    _ _ _ _ _ c3Zero equal

theorem b5_bit31_preserves_first_round_path (block : Block)
    (guards : Cryptopals.MD4B5M10Correction55.m10Guards block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4B5M10Correction55.m10Correction block)) = true := by
  apply b5_preserves_first_round_path_of_traces block _ ?_ ?_ ?_ ?_ ready
  · intro step early
    rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    unfold Cryptopals.MD4B5M10Correction55.m10Correction
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨14, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 14; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨12, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 12; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨10, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 10; omega)]
  · intro bit used
    rw [path_step_is_first_round _ 10 (by decide),
      path_step_is_first_round _ 10 (by decide),
      b5_high_c3_trace block guards]
    have zero : (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[1] &&&
          Cryptopals.MD4B5BitCorrection55.mask18 = 0 := by
      have h := guards.1
      rw [Cryptopals.MD4B5FirstRoundBridge55.local_c3_trace] at h
      exact h
    rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zero]
    rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals simp [Cryptopals.MD4B5BitCorrection55.mask18]
  · intro bit _
    rw [path_step_is_first_round _ 11 (by decide),
      path_step_is_first_round _ 11 (by decide), b5_high_b3_trace block guards]
  · exact Cryptopals.MD4B5M10Correction55.m10_correction_rejoins_first_round
      block guards

theorem b5_checked31_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4B5Ordered55.correct31Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4B5Ordered55.correct31Checked at accepted
  split_ifs at accepted with met guards
  · cases accepted
    exact ready
  · cases accepted
    exact b5_bit31_preserves_first_round_path block guards ready

theorem b5_stages_preserve_first_round_path
    (block after28 after29 final : Block)
    (first : Cryptopals.MD4B5Ordered55.correct28Checked block = some after28)
    (second : Cryptopals.MD4B5Ordered55.correct29Checked after28 = some after29)
    (third : Cryptopals.MD4B5Ordered55.correct31Checked after29 = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true :=
  b5_checked31_preserves_first_round_path after29 final third
    (b5_checked29_preserves_first_round_path after28 after29 second
      (b5_checked28_preserves_first_round_path block after28 first ready))

theorem source_after_complete_b5_reaches_full_first_round_path
    (initial : Block) :
    ∃ beforeB5 afterB5 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some afterB5 ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds afterB5) = true := by
  obtain ⟨beforeB5, b5Ready, _, _, _, _, _, _, _, _, _, c5Stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨sameC5, sourceStages, c5Ready⟩ :=
    source_after_complete_c5_reaches_full_first_round_path initial
  have unique := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sameC5 c5Stages sourceStages
  subst sameC5
  obtain ⟨after28, after29, afterB5, first, second, third⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages beforeB5 b5Ready
  exact ⟨beforeB5, afterB5, c5Stages,
    Cryptopals.MD4B5Ordered55.run_b5_of_stages beforeB5 after28 after29
      afterB5 first second third,
    b5_stages_preserve_first_round_path beforeB5 after28 after29 afterB5
      first second third c5Ready⟩

theorem a6_signed_preserves_step0 (block : Block) (bit : BitVec 5) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 0 =
    Cryptopals.MD4Path55.stepWord block 0 := by
  rw [step0_eq_first1, step0_eq_first1]
  change (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0
    (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit))[1] =
    (Cryptopals.MD4.roundStep Cryptopals.MD4.initial 0 0 block)[1]
  have word : Cryptopals.MD4ModificationCore.inputWord
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 0 0 =
      Cryptopals.MD4ModificationCore.inputWord block 0 0 := by
    simpa [Cryptopals.MD4ModificationCore.inputWord,
      Cryptopals.MD4.wordIndex,
      Cryptopals.MD4A6Correction55.naitoSignedA6Candidate] using
      (Cryptopals.MD4A6Correction55.repair_m1_keeps_other_word
        block (Cryptopals.MD4A6Correction55.signedM1 block bit)
        ⟨0, by decide⟩ (by decide))
  exact congrArg (fun state : Cryptopals.MD4.State => state[1])
    (Cryptopals.MD4StateShift55.first_step_same_word
      Cryptopals.MD4.initial
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
      block 0 word)

theorem a6_signed_preserves_later_first_round_step (block : Block)
    (bit : BitVec 5) (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit)
    (step : Nat) (later : 6 ≤ step ∧ step < 16) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) step =
    Cryptopals.MD4Path55.stepWord block step := by
  let candidate := Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit
  have stable : Cryptopals.MD4A6Correction55.a2Stable block
      (Cryptopals.MD4A6Correction55.signedM1 block bit) :=
    (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).1
  have rejoined := Cryptopals.MD4A6Correction55.repair_m1_rejoins_at_d2
    block (Cryptopals.MD4A6Correction55.signedM1 block bit) stable
  have words : ∀ index : Fin 16, 6 ≤ index.val →
      candidate[index.val] = block[index.val] := by
    intro index bound
    exact Cryptopals.MD4A6Correction55.repair_m1_keeps_other_word
      block (Cryptopals.MD4A6Correction55.signedM1 block bit) index
        (by omega)
  have equal : 6 + (step + 1 - 6) = step + 1 := by omega
  have prefixEq := Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
    Cryptopals.MD4.initial candidate block 6 (step + 1 - 6)
    (by omega) rejoined words
  rw [equal] at prefixEq
  rw [path_step_is_first_round _ step later.2,
    path_step_is_first_round _ step later.2, prefixEq]

theorem a6_signed_preserves_d1_path_bit (block : Block) (bit : BitVec 5)
    (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (position : Nat)
    (used : position = 6 ∨ position = 7 ∨ position = 10 ∨ position = 25) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 1).getLsbD
        position =
    (Cryptopals.MD4Path55.stepWord block 1).getLsbD position := by
  have maskZero : (((1 : BitVec 32) <<< (bit + 7).toNat).getLsbD position) =
      false := by
    rcases valid with rfl | rfl | rfl
    all_goals rcases used with rfl | rfl | rfl | rfl
    all_goals decide
  have difference := Cryptopals.MD4A6Correction55.signed_repair_d1_difference
    block bit
  have sampled := congrArg (fun word : BitVec 32 => word.getLsbD position)
    difference
  rw [step1_eq_first2, step1_eq_first2]
  simp only [BitVec.getLsbD_xor, maskZero] at sampled
  cases left : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 2)[1].getLsbD
        position <;>
    cases right : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block 2)[1].getLsbD position <;>
    simp_all [Cryptopals.MD4A6Correction55.naitoSignedA6Candidate]

def a6StableStepBit (step bit : Nat) : Prop :=
  step = 0 ∨
    (step = 1 ∧ (bit = 6 ∨ bit = 7 ∨ bit = 10 ∨ bit = 25)) ∨
    (2 ≤ step ∧ step < 16)

def a6StableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  a6StableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      a6StableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_a6_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    a6StableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep = 0 ∨
          (item.lhsStep = 1 ∧
            (item.lhsBit = 6 ∨ item.lhsBit = 7 ∨ item.lhsBit = 10 ∨
              item.lhsBit = 25)) ∨
          (2 ≤ item.lhsStep ∧ item.lhsStep < 16)) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep = 0 ∨
            (item.rhsStep = 1 ∧
              (item.rhsBit = 6 ∨ item.rhsBit = 7 ∨ item.rhsBit = 10 ∨
                item.rhsBit = 25)) ∨
            (2 ≤ item.rhsStep ∧ item.rhsStep < 16))))) = true := by
    decide +kernel
  simpa only [a6StableCondition, a6StableStepBit, decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem a6_signed_preserves_first_round_path_step_bit (block : Block)
    (bit : BitVec 5) (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit)
    (step position : Nat) (used : a6StableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
      step).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  rcases used with rfl | ⟨rfl, d1Used⟩ | later
  · rw [a6_signed_preserves_step0]
  · exact a6_signed_preserves_d1_path_bit block bit valid position d1Used
  · by_cases early : step < 6
    · have cases : step = 2 ∨ step = 3 ∨ step = 4 ∨ step = 5 := by omega
      rcases cases with rfl | rfl | rfl | rfl
      · rw [step2_eq_first3, step2_eq_first3,
          Cryptopals.MD4A6Correction55.naitoSignedA6Candidate,
          Cryptopals.MD4A6Correction55.repair_m1_restores_c1]
      · rw [step3_eq_first4_b, step3_eq_first4_b,
          Cryptopals.MD4A6Correction55.naitoSignedA6Candidate,
          Cryptopals.MD4A6Correction55.repair_m1_restores_b1]
      · have stable := (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
          block bit shield).1
        rw [step4_eq_first5, step4_eq_first5,
          Cryptopals.MD4A6Correction55.naitoSignedA6Candidate,
          Cryptopals.MD4A6Correction55.repair_m1_keeps_a2 block _ stable]
      · rw [step5_eq_first6, step5_eq_first6,
          Cryptopals.MD4A6Correction55.naitoSignedA6Candidate,
          Cryptopals.MD4A6Correction55.repair_m1_restores_d2]
    · rw [a6_signed_preserves_later_first_round_step block bit shield step
        (by omega)]

theorem a6_signed_preserves_first_round_path (block : Block)
    (bit : BitVec 5) (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)) =
          true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ := first_round_a6_stable_indices condition member
  have lhs := a6_signed_preserves_first_round_path_step_bit
    block bit valid shield condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact a6_signed_preserves_first_round_path_step_bit block bit valid shield
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem a6_checked_preserves_first_round_path (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (accepted : Cryptopals.MD4A6Ordered55.correctA6Checked block bit wanted =
      some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4A6Ordered55.correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact ready
  · cases accepted
    exact a6_signed_preserves_first_round_path block bit valid shield ready

theorem a6_stages_preserve_first_round_path
    (block after28 after29 final : Block)
    (first : Cryptopals.MD4A6Ordered55.correctA6Checked block (25#5) true =
      some after28)
    (second : Cryptopals.MD4A6Ordered55.correctA6Checked after28 (26#5)
      false = some after29)
    (third : Cryptopals.MD4A6Ordered55.correctA6Checked after29 (28#5) true =
      some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true :=
  a6_checked_preserves_first_round_path after29 final (28#5) true
    (Or.inr (Or.inr rfl)) third
    (a6_checked_preserves_first_round_path after28 after29 (26#5) false
      (Or.inr (Or.inl rfl)) second
      (a6_checked_preserves_first_round_path block after28 (25#5) true
        (Or.inl rfl) first ready))

theorem a6_ready_stages (block : Block)
    (shields : Cryptopals.MD4A6Ordered55.allA6Shields block) :
    ∃ after28 after29 final : Block,
      Cryptopals.MD4A6Ordered55.correctA6Checked block (25#5) true =
        some after28 ∧
      Cryptopals.MD4A6Ordered55.correctA6Checked after28 (26#5) false =
        some after29 ∧
      Cryptopals.MD4A6Ordered55.correctA6Checked after29 (28#5) true =
        some final := by
  obtain ⟨after28, first⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded block (25#5) true
      shields.1
  have shield26 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    block after28 (25#5) true (26#5) shields.2.1 first
  have shield31After28 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    block after28 (25#5) true (28#5) shields.2.2 first
  obtain ⟨after29, second⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded after28 (26#5) false
      shield26
  have shield31 := Cryptopals.MD4A6Ordered55.checked_preserves_shield
    after28 after29 (26#5) false (28#5) shield31After28 second
  obtain ⟨final, third⟩ :=
    Cryptopals.MD4A6Ordered55.checked_accepts_shielded after29 (28#5) true
      shield31
  exact ⟨after28, after29, final, first, second, third⟩

theorem source_after_complete_a6_reaches_full_first_round_path
    (initial : Block) :
    ∃ beforeB5 beforeA6 afterA6 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some afterA6 ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds afterA6) = true := by
  obtain ⟨beforeB5, b5Guards, a6Shields, _, _, _, _, _, _, _, _, c5Stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨sameC5, sourceStages, c5Ready⟩ :=
    source_after_complete_c5_reaches_full_first_round_path initial
  have unique := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sameC5 c5Stages sourceStages
  subst sameC5
  obtain ⟨after28B5, after29B5, beforeA6, firstB5, secondB5, thirdB5⟩ :=
    Cryptopals.MD4B5Ordered55.ready_b5_stages beforeB5 b5Guards
  have ranB5 := Cryptopals.MD4B5Ordered55.run_b5_of_stages
    beforeB5 after28B5 after29B5 beforeA6 firstB5 secondB5 thirdB5
  have b5Ready := b5_stages_preserve_first_round_path beforeB5 after28B5
    after29B5 beforeA6 firstB5 secondB5 thirdB5 c5Ready
  have sameB1 := Cryptopals.MD4A6B5Shield55.b5_stages_preserve_b1
    beforeB5 after28B5 after29B5 beforeA6 firstB5 secondB5 thirdB5
  have a6Ready : Cryptopals.MD4A6Ordered55.allA6Shields beforeA6 := by
    unfold Cryptopals.MD4A6Ordered55.allA6Shields
      Cryptopals.MD4A6Ordered55.b1Shield at a6Shields ⊢
    rw [show (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial beforeA6 4)[1] =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial beforeB5 4)[1] from sameB1]
    exact a6Shields
  obtain ⟨after28A6, after29A6, afterA6, firstA6, secondA6, thirdA6⟩ :=
    a6_ready_stages beforeA6 a6Ready
  have ranA6 : Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 =
      some afterA6 := by
    exact Cryptopals.MD4B5Ordered55.compose_three_accepts
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (25#5) true)
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (26#5) false)
      (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
        current (28#5) true)
      beforeA6 after28A6 after29A6 afterA6 firstA6 secondA6 thirdA6
  exact ⟨beforeB5, beforeA6, afterA6, c5Stages, ranB5, ranA6,
    a6_stages_preserve_first_round_path beforeA6 after28A6 after29A6
      afterA6 firstA6 secondA6 thirdA6 b5Ready⟩

theorem d6_signed_preserves_d2_path_bit (block : Block) (position : Nat)
    (used : position = 12 ∨ position = 13 ∨ position = 14 ∨
      position = 18 ∨ position = 19 ∨ position = 20 ∨
      position = 21 ∨ position = 25) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 5).getLsbD
        position =
    (Cryptopals.MD4Path55.stepWord block 5).getLsbD position := by
  have maskZero : (((1 : BitVec 32) <<< 30).getLsbD position) = false := by
    rcases used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals decide
  have difference := Cryptopals.MD4D6Correction55.signed_repair_d2_difference
    block
  have sampled := congrArg (fun word : BitVec 32 => word.getLsbD position)
    difference
  rw [step5_eq_first6, step5_eq_first6]
  simp only [BitVec.getLsbD_xor, maskZero] at sampled
  cases left : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 6)[1].getLsbD
        position <;>
    cases right : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block 6)[1].getLsbD position <;>
    simp_all [Cryptopals.MD4D6Correction55.naitoSignedD6Candidate]

def d6StableStepBit (step bit : Nat) : Prop :=
  step < 5 ∨
    (step = 5 ∧ (bit = 12 ∨ bit = 13 ∨ bit = 14 ∨ bit = 18 ∨
      bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 25)) ∨
    (6 ≤ step ∧ step < 16)

def d6StableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  d6StableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      d6StableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_d6_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    d6StableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep < 5 ∨
          (item.lhsStep = 5 ∧
            (item.lhsBit = 12 ∨ item.lhsBit = 13 ∨ item.lhsBit = 14 ∨
              item.lhsBit = 18 ∨ item.lhsBit = 19 ∨ item.lhsBit = 20 ∨
              item.lhsBit = 21 ∨ item.lhsBit = 25)) ∨
          (6 ≤ item.lhsStep ∧ item.lhsStep < 16)) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep < 5 ∨
            (item.rhsStep = 5 ∧
              (item.rhsBit = 12 ∨ item.rhsBit = 13 ∨ item.rhsBit = 14 ∨
                item.rhsBit = 18 ∨ item.rhsBit = 19 ∨ item.rhsBit = 20 ∨
                item.rhsBit = 21 ∨ item.rhsBit = 25)) ∨
            (6 ≤ item.rhsStep ∧ item.rhsStep < 16))))) = true := by
    decide +kernel
  simpa only [d6StableCondition, d6StableStepBit, decide_eq_true_eq] using
    (List.all_eq_true.mp certified) condition member

theorem d6_signed_preserves_other_first_round_step (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (step : Nat) (other : step < 5 ∨ (6 ≤ step ∧ step < 16)) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) step =
    Cryptopals.MD4Path55.stepWord block step := by
  let candidate := Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block
  let newM5 := Cryptopals.MD4D6Correction55.signedM5 block
  rcases other with early | later
  · rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4SkippedRepair55.preserves_prior block
        ⟨5, by decide⟩ newM5 (step + 1) (by
          change step + 1 ≤ 5; omega))
  · have stable : Cryptopals.MD4D6Correction55.a3Stable block newM5 :=
      (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
        block shield).1
    by_cases short : step < 10
    · have cases : step = 6 ∨ step = 7 ∨ step = 8 ∨ step = 9 := by omega
      rcases cases with rfl | rfl | rfl | rfl
      · rw [step6_eq_first7, step6_eq_first7]
        simpa only [candidate,
          Cryptopals.MD4D6Correction55.naitoSignedD6Candidate,
          Cryptopals.MD4D6Correction55.repairM5ForD6] using
          (Cryptopals.MD4SkippedRepair55.restores_first block
            ⟨5, by decide⟩ newM5)
      · rw [step7_eq_first8, step7_eq_first8]
        simpa only [candidate,
          Cryptopals.MD4D6Correction55.naitoSignedD6Candidate,
          Cryptopals.MD4D6Correction55.repairM5ForD6] using
          (Cryptopals.MD4SkippedRepair55.restores_second block
            ⟨5, by decide⟩ newM5)
      · rw [step8_eq_first9, step8_eq_first9]
        simpa only [candidate,
          Cryptopals.MD4D6Correction55.naitoSignedD6Candidate,
          Cryptopals.MD4D6Correction55.repairM5ForD6] using
          (Cryptopals.MD4SkippedRepair55.keeps_skipped_output block
            ⟨5, by decide⟩ newM5 stable)
      · rw [step9_eq_first10, step9_eq_first10]
        simpa only [candidate,
          Cryptopals.MD4D6Correction55.naitoSignedD6Candidate,
          Cryptopals.MD4D6Correction55.repairM5ForD6] using
          (Cryptopals.MD4SkippedRepair55.restores_fourth block
            ⟨5, by decide⟩ newM5)
    · have rejoined := Cryptopals.MD4SkippedRepair55.rejoins block
        ⟨5, by decide⟩ newM5 stable
      have words : ∀ index : Fin 16, 10 ≤ index.val →
          candidate[index.val] = block[index.val] := by
        intro index bound
        exact Cryptopals.MD4D6Correction55.repair_m5_keeps_other_word
          block newM5 index (by omega)
      have equal : 10 + (step + 1 - 10) = step + 1 := by omega
      have prefixEq := Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
        Cryptopals.MD4.initial candidate block 10 (step + 1 - 10)
        (by omega) rejoined words
      rw [equal] at prefixEq
      rw [path_step_is_first_round _ step later.2,
        path_step_is_first_round _ step later.2, prefixEq]

theorem d6_signed_preserves_first_round_path_step_bit (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (step position : Nat) (used : d6StableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block)
      step).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  rcases used with early | ⟨rfl, d2Used⟩ | later
  · rw [d6_signed_preserves_other_first_round_step block shield step
      (Or.inl early)]
  · exact d6_signed_preserves_d2_path_bit block position d2Used
  · rw [d6_signed_preserves_other_first_round_step block shield step
      (Or.inr later)]

theorem d6_signed_preserves_first_round_path (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ := first_round_d6_stable_indices condition member
  have lhs := d6_signed_preserves_first_round_path_step_bit
    block shield condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact d6_signed_preserves_first_round_path_step_bit block shield
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem d6_checked_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4D6Ordered55.correctD6Checked block = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4D6Ordered55.correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact ready
  · cases accepted
    exact d6_signed_preserves_first_round_path block shield ready

theorem source_after_complete_d6_reaches_full_first_round_path
    (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 afterD6 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some afterD6 ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds afterD6) = true := by
  obtain ⟨beforeB5, beforeA6, beforeD6, c5Stages, ranB5, ranA6, ready⟩ :=
    source_after_complete_a6_reaches_full_first_round_path initial
  obtain ⟨sourceB5, sourceA6, sourceD6, afterD6,
      sourceRanB5, sourceRanA6, ranD6, _, _, _, _, sourceStages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sourceB5 c5Stages sourceStages
  subst sourceB5
  have sameA6 : beforeA6 = sourceA6 :=
    Option.some.inj (ranB5.symm.trans sourceRanB5)
  subst sourceA6
  have sameD6 : beforeD6 = sourceD6 :=
    Option.some.inj (ranA6.symm.trans sourceRanA6)
  subst sourceD6
  exact ⟨beforeB5, beforeA6, beforeD6, afterD6, c5Stages, ranB5, ranA6,
    ranD6, d6_checked_preserves_first_round_path beforeD6 afterD6 ranD6
      ready⟩

theorem c6_low_signed_preserves_d3_path_bit (block : Block) (bit : BitVec 5)
    (valid : bit = 28#5 ∨ bit = 29#5) (position : Nat)
    (used : position = 12 ∨ position = 13 ∨ position = 14 ∨
      position = 16 ∨ position = 19 ∨ position = 20 ∨
      position = 21 ∨ position = 22 ∨ position = 25 ∨
      position = 29 ∨ position = 31) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9))
      9).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block 9).getLsbD position := by
  have maskZero : (((1 : BitVec 32) <<< ((bit - 9) + 7).toNat).getLsbD
      position) = false := by
    rcases valid with rfl | rfl
    all_goals rcases used with rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl
    all_goals decide
  have difference := Cryptopals.MD4C6Correction55.signed_repair_d3_difference
    block (bit - 9)
  have sampled := congrArg (fun word : BitVec 32 => word.getLsbD position)
    difference
  rw [step9_eq_first10, step9_eq_first10]
  simp only [BitVec.getLsbD_xor, maskZero] at sampled
  cases left : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9))
      10)[1].getLsbD position <;>
    cases right : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block 10)[1].getLsbD position <;>
    simp_all [Cryptopals.MD4C6Correction55.naitoSignedC6Candidate]

def c6LowStableStepBit (step bit : Nat) : Prop :=
  step < 9 ∨
    (step = 9 ∧ (bit = 12 ∨ bit = 13 ∨ bit = 14 ∨ bit = 16 ∨
      bit = 19 ∨ bit = 20 ∨ bit = 21 ∨ bit = 22 ∨ bit = 25 ∨
      bit = 29 ∨ bit = 31)) ∨
    (10 ≤ step ∧ step < 16)

def c6LowStableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  c6LowStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      c6LowStableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_c6_low_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    c6LowStableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep < 9 ∨
          (item.lhsStep = 9 ∧
            (item.lhsBit = 12 ∨ item.lhsBit = 13 ∨ item.lhsBit = 14 ∨
              item.lhsBit = 16 ∨ item.lhsBit = 19 ∨ item.lhsBit = 20 ∨
              item.lhsBit = 21 ∨ item.lhsBit = 22 ∨ item.lhsBit = 25 ∨
              item.lhsBit = 29 ∨ item.lhsBit = 31)) ∨
          (10 ≤ item.lhsStep ∧ item.lhsStep < 16)) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep < 9 ∨
            (item.rhsStep = 9 ∧
              (item.rhsBit = 12 ∨ item.rhsBit = 13 ∨ item.rhsBit = 14 ∨
                item.rhsBit = 16 ∨ item.rhsBit = 19 ∨ item.rhsBit = 20 ∨
                item.rhsBit = 21 ∨ item.rhsBit = 22 ∨ item.rhsBit = 25 ∨
                item.rhsBit = 29 ∨ item.rhsBit = 31)) ∨
            (10 ≤ item.rhsStep ∧ item.rhsStep < 16))))) = true := by
    decide +kernel
  simpa only [c6LowStableCondition, c6LowStableStepBit,
    decide_eq_true_eq] using
      (List.all_eq_true.mp certified) condition member

theorem c6_low_signed_preserves_other_first_round_step (block : Block)
    (input : BitVec 5)
    (shield : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : BitVec 32) <<< (input + 7).toNat) =
          ((1 : BitVec 32) <<< (input + 7).toNat))
    (step : Nat) (other : step < 9 ∨ (10 ≤ step ∧ step < 16)) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block input) step =
    Cryptopals.MD4Path55.stepWord block step := by
  let candidate := Cryptopals.MD4C6Correction55.naitoSignedC6Candidate
    block input
  let newM9 := Cryptopals.MD4C6Correction55.signedM9 block input
  rcases other with early | later
  · rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    exact congrArg (fun state : Cryptopals.MD4.State => state[1])
      (Cryptopals.MD4SkippedRepair55.preserves_prior block
        ⟨9, by decide⟩ newM9 (step + 1) (by
          change step + 1 ≤ 9; omega))
  · have stable : Cryptopals.MD4C6Correction55.a4Stable block newM9 :=
      (Cryptopals.MD4C6Correction55.naito_signed_c6_preserves_d6
        block input shield).1
    by_cases short : step < 14
    · have cases : step = 10 ∨ step = 11 ∨ step = 12 ∨ step = 13 := by omega
      rcases cases with rfl | rfl | rfl | rfl
      · rw [step10_eq_first11, step10_eq_first11]
        simpa only [candidate,
          Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
          Cryptopals.MD4C6Correction55.repairM9ForC6] using
          (Cryptopals.MD4SkippedRepair55.restores_first block
            ⟨9, by decide⟩ newM9)
      · rw [step11_eq_first12, step11_eq_first12]
        simpa only [candidate,
          Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
          Cryptopals.MD4C6Correction55.repairM9ForC6] using
          (Cryptopals.MD4SkippedRepair55.restores_second block
            ⟨9, by decide⟩ newM9)
      · rw [step12_eq_first13, step12_eq_first13]
        simpa only [candidate,
          Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
          Cryptopals.MD4C6Correction55.repairM9ForC6] using
          (Cryptopals.MD4SkippedRepair55.keeps_skipped_output block
            ⟨9, by decide⟩ newM9 stable)
      · rw [step13_eq_first14, step13_eq_first14]
        simpa only [candidate,
          Cryptopals.MD4C6Correction55.naitoSignedC6Candidate,
          Cryptopals.MD4C6Correction55.repairM9ForC6] using
          (Cryptopals.MD4SkippedRepair55.restores_fourth block
            ⟨9, by decide⟩ newM9)
    · have rejoined := Cryptopals.MD4SkippedRepair55.rejoins block
        ⟨9, by decide⟩ newM9 stable
      have words : ∀ index : Fin 16, 14 ≤ index.val →
          candidate[index.val] = block[index.val] := by
        intro index bound
        exact Cryptopals.MD4C6Correction55.repair_m9_keeps_other_word
          block newM9 index (by omega)
      have equal : 14 + (step + 1 - 14) = step + 1 := by omega
      have prefixEq := Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
        Cryptopals.MD4.initial candidate block 14 (step + 1 - 14)
        (by omega) rejoined words
      rw [equal] at prefixEq
      rw [path_step_is_first_round _ step later.2,
        path_step_is_first_round _ step later.2, prefixEq]

theorem c6_low_signed_preserves_path_step_bit (block : Block) (bit : BitVec 5)
    (valid : bit = 28#5 ∨ bit = 29#5)
    (shield : Cryptopals.MD4C6Ordered55.b3Shield block bit)
    (step position : Nat) (used : c6LowStableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9))
      step).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  have shieldInput : (Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial block 12)[1] &&&
        ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) =
          ((1 : BitVec 32) <<< ((bit - 9) + 7).toNat) := by
    rcases valid with rfl | rfl <;> exact shield
  rcases used with early | ⟨rfl, d3Used⟩ | later
  · rw [c6_low_signed_preserves_other_first_round_step block (bit - 9)
      shieldInput step (Or.inl early)]
  · exact c6_low_signed_preserves_d3_path_bit block bit valid position d3Used
  · rw [c6_low_signed_preserves_other_first_round_step block (bit - 9)
      shieldInput step (Or.inr later)]

theorem c6_low_signed_preserves_first_round_path (block : Block)
    (bit : BitVec 5) (valid : bit = 28#5 ∨ bit = 29#5)
    (shield : Cryptopals.MD4C6Ordered55.b3Shield block bit)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block
          (bit - 9))) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c6_low_stable_indices condition member
  have lhs := c6_low_signed_preserves_path_step_bit
    block bit valid shield condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C6Correction55.naitoSignedC6Candidate block (bit - 9))
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c6_low_signed_preserves_path_step_bit block bit valid shield
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c6_low_checked_preserves_first_round_path (block final : Block)
    (bit : BitVec 5) (equal : Bool)
    (valid : bit = 28#5 ∨ bit = 29#5)
    (accepted : Cryptopals.MD4C6Ordered55.correctC6Checked block bit equal =
      some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C6Ordered55.correctC6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact ready
  · cases accepted
    exact c6_low_signed_preserves_first_round_path block bit valid shield ready

theorem c6_low_stages_preserve_first_round_path
    (block after28 final : Block)
    (first : Cryptopals.MD4C6Ordered55.correctC6Checked block (28#5) true =
      some after28)
    (second : Cryptopals.MD4C6Ordered55.correctC6Checked after28 (29#5)
      false = some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true :=
  c6_low_checked_preserves_first_round_path after28 final (29#5) false
    (Or.inr rfl) second
    (c6_low_checked_preserves_first_round_path block after28 (28#5) true
      (Or.inl rfl) first ready)

theorem source_after_c6_low_reaches_full_first_round_path
    (initial : Block) :
    ∃ beforeC6 afterLow : Block,
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some afterLow ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds afterLow) = true := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
      c5Stages, ranB5, ranA6, ranD6, ready⟩ :=
    source_after_complete_d6_reaches_full_first_round_path initial
  obtain ⟨sourceB5, sourceA6, sourceD6, sourceC6,
      sourceRanB5, sourceRanA6, sourceRanD6, shields, _, _, _, sourceStages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sourceB5 c5Stages sourceStages
  subst sourceB5
  have sameA6 : beforeA6 = sourceA6 :=
    Option.some.inj (ranB5.symm.trans sourceRanB5)
  subst sourceA6
  have sameD6 : beforeD6 = sourceD6 :=
    Option.some.inj (ranA6.symm.trans sourceRanA6)
  subst sourceD6
  have sameC6 : beforeC6 = sourceC6 :=
    Option.some.inj (ranD6.symm.trans sourceRanD6)
  subst sourceC6
  obtain ⟨after28, afterLow, first, second, ranLow, _, _⟩ :=
    Cryptopals.MD4C6Ordered55.ready_run_c6_low_stages beforeC6 shields
  exact ⟨beforeC6, afterLow, ranLow,
    c6_low_stages_preserve_first_round_path beforeC6 after28 afterLow
      first second ready⟩

theorem c6_high_rejoins_prefix11 (block : Block)
    (prepared : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) 11 =
    Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
      block 11 := by
  exact Cryptopals.MD4C6Bit32Correction55.guarded_prefix11_rejoins
    block (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)
    (Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_prefix6
      block).symm
    (Cryptopals.MD4C6Bit32Correction55.special_correction_word6 block)
    (Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_other_word
      block ⟨7, by decide⟩ (by decide) (by decide) (by decide))
    (Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_other_word
      block ⟨8, by decide⟩ (by decide) (by decide) (by decide))
    (Cryptopals.MD4C6Bit32Correction55.special_correction_word9 block)
    (Cryptopals.MD4C6Bit32Correction55.special_correction_word10 block)
    prepared

theorem rejoined_prefix11_preserves_steps7_to10 (before after : Block)
    (same : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 11 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 11)
    (step : Nat) (middle : 7 ≤ step ∧ step ≤ 10) :
    Cryptopals.MD4Path55.stepWord after step =
      Cryptopals.MD4Path55.stepWord before step := by
  have eighth (block : Block) : Cryptopals.MD4Path55.stepWord block 7 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[0] := by
    have expansion := Cryptopals.MD4StateShift55.first_four_expansion
      Cryptopals.MD4.initial block 7
    have output := congrArg (fun state : Cryptopals.MD4.State => state[0])
      expansion
    simpa only [step7_eq_first8, Nat.reduceAdd,
      Cryptopals.MD4StateShift55.shift_four_first] using output.symm
  have ninth (block : Block) : Cryptopals.MD4Path55.stepWord block 8 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[3] := by
    have expansion := Cryptopals.MD4StateShift55.first_four_expansion
      Cryptopals.MD4.initial block 7
    have output := congrArg (fun state : Cryptopals.MD4.State => state[3])
      expansion
    simpa only [step8_eq_first9, Nat.reduceAdd, shift_four_second] using
      output.symm
  have tenth (block : Block) : Cryptopals.MD4Path55.stepWord block 9 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[2] := by
    have expansion := Cryptopals.MD4StateShift55.first_four_expansion
      Cryptopals.MD4.initial block 7
    have output := congrArg (fun state : Cryptopals.MD4.State => state[2])
      expansion
    simpa only [step9_eq_first10, Nat.reduceAdd, shift_four_third] using
      output.symm
  have eleventh (block : Block) : Cryptopals.MD4Path55.stepWord block 10 =
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 11)[1] := step10_eq_first11 block
  have cases : step = 7 ∨ step = 8 ∨ step = 9 ∨ step = 10 := by omega
  rcases cases with rfl | rfl | rfl | rfl
  · rw [eighth, eighth, same]
  · rw [ninth, ninth, same]
  · rw [tenth, tenth, same]
  · rw [eleventh, eleventh, same]

theorem c6_high_c2_trace (block : Block)
    (prepared : Cryptopals.MD4C6HighOrdered55.highReady block) :
    Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) 6 =
    Cryptopals.MD4Path55.stepWord block 6 +
      Cryptopals.MD4C6Bit32Correction55.mask22 := by
  rw [step6_eq_first7, step6_eq_first7]
  change (Cryptopals.MD4.roundStep
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) 6)
      0 6 (Cryptopals.MD4C6Bit32Correction55.specialCorrection block))[1] =
    (Cryptopals.MD4.roundStep
      (Cryptopals.MD4ModificationCore.firstRoundPrefix Cryptopals.MD4.initial
        block 6) 0 6 block)[1] +
      Cryptopals.MD4C6Bit32Correction55.mask22
  rw [Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_prefix6,
    Cryptopals.MD4ModificationCore.first_round_step_output,
    Cryptopals.MD4ModificationCore.first_round_step_output]
  rw [Cryptopals.MD4ModificationCore.first_round_read
      (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) 6
      (by decide),
    Cryptopals.MD4ModificationCore.first_round_read block 6 (by decide),
    Cryptopals.MD4C6Bit32Correction55.special_correction_word6]
  have zero : Cryptopals.MD4ModificationCore.forwardFirst
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[0]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[1]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[2]
      (Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 6)[3] block[6] 11 &&&
        Cryptopals.MD4C6Bit32Correction55.mask22 = 0 := by
    exact prepared.1
  simpa only [show Cryptopals.MD4.shift 0 6 = 11 by decide] using
    (Cryptopals.MD4C6Bit32Correction55.first_step_m6_increment
      _ _ _ _ block[6] zero)

def c6HighStableStepBit (step bit : Nat) : Prop :=
  step < 6 ∨
    (step = 6 ∧ (bit = 12 ∨ bit = 13 ∨ bit = 14 ∨ bit = 16 ∨
      bit = 18 ∨ bit = 19 ∨ bit = 20 ∨ bit = 21)) ∨
    (7 ≤ step ∧ step < 16)

def c6HighStableCondition
    (condition : Cryptopals.MD4Path55.BitCondition) : Prop :=
  c6HighStableStepBit condition.lhsStep condition.lhsBit ∧
    (condition.rhsStep = 48 ∨ condition.rhsStep = 49 ∨
      c6HighStableStepBit condition.rhsStep condition.rhsBit)

theorem first_round_c6_high_stable_indices
    (condition : Cryptopals.MD4Path55.BitCondition)
    (member : condition ∈ Cryptopals.MD4Path55.allConditions.take 97) :
    c6HighStableCondition condition := by
  have certified : (Cryptopals.MD4Path55.allConditions.take 97).all
      (fun item => decide
        ((item.lhsStep < 6 ∨
          (item.lhsStep = 6 ∧
            (item.lhsBit = 12 ∨ item.lhsBit = 13 ∨ item.lhsBit = 14 ∨
              item.lhsBit = 16 ∨ item.lhsBit = 18 ∨ item.lhsBit = 19 ∨
              item.lhsBit = 20 ∨ item.lhsBit = 21)) ∨
          (7 ≤ item.lhsStep ∧ item.lhsStep < 16)) ∧
         (item.rhsStep = 48 ∨ item.rhsStep = 49 ∨
          (item.rhsStep < 6 ∨
            (item.rhsStep = 6 ∧
              (item.rhsBit = 12 ∨ item.rhsBit = 13 ∨ item.rhsBit = 14 ∨
                item.rhsBit = 16 ∨ item.rhsBit = 18 ∨ item.rhsBit = 19 ∨
                item.rhsBit = 20 ∨ item.rhsBit = 21)) ∨
            (7 ≤ item.rhsStep ∧ item.rhsStep < 16))))) = true := by
    decide +kernel
  simpa only [c6HighStableCondition, c6HighStableStepBit,
    decide_eq_true_eq] using
      (List.all_eq_true.mp certified) condition member

theorem c6_high_preserves_path_step_bit (block : Block)
    (prepared : Cryptopals.MD4C6HighOrdered55.highReady block)
    (step position : Nat) (used : c6HighStableStepBit step position) :
    (Cryptopals.MD4Path55.stepWord
      (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)
      step).getLsbD position =
    (Cryptopals.MD4Path55.stepWord block step).getLsbD position := by
  rcases used with early | ⟨rfl, c2Used⟩ | later
  · rw [path_step_is_first_round _ step (by omega),
      path_step_is_first_round _ step (by omega)]
    unfold Cryptopals.MD4C6Bit32Correction55.specialCorrection
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨10, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 10; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨9, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 9; omega)]
    rw [Cryptopals.MD4ModificationCore.prefix_rewrite_preserves_before
      Cryptopals.MD4.initial _ ⟨6, by decide⟩ _ (step + 1) (by
        change step + 1 ≤ 6; omega)]
  · rw [c6_high_c2_trace block prepared]
    have zero : (Cryptopals.MD4Path55.stepWord block 6) &&&
        Cryptopals.MD4C6Bit32Correction55.mask22 = 0 := by
      rw [step6_eq_first7]
      change (Cryptopals.MD4.roundStep
        (Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial block 6) 0 6 block)[1] &&& _ = 0
      rw [Cryptopals.MD4ModificationCore.first_round_step_output,
        Cryptopals.MD4ModificationCore.first_round_read block 6 (by decide)]
      simpa only [show Cryptopals.MD4.shift 0 6 = 11 by decide] using
        prepared.1
    rw [Cryptopals.MD4C6Bit32Correction55.add_disjoint_eq_xor _ _ zero]
    rcases c2Used with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    all_goals simp [Cryptopals.MD4C6Bit32Correction55.mask22]
  · by_cases middle : step ≤ 10
    · rw [rejoined_prefix11_preserves_steps7_to10 block _
        (c6_high_rejoins_prefix11 block prepared) step (by omega)]
    · have joined := c6_high_rejoins_prefix11 block prepared
      have words : ∀ index : Fin 16, 11 ≤ index.val →
          (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)[index.val] =
            block[index.val] := by
        intro index bound
        exact Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_other_word
          block index (by omega) (by omega) (by omega)
      have equal : 11 + (step + 1 - 11) = step + 1 := by omega
      have prefixEq := Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
        Cryptopals.MD4.initial
        (Cryptopals.MD4C6Bit32Correction55.specialCorrection block) block
        11 (step + 1 - 11) (by omega) joined words
      rw [equal] at prefixEq
      rw [path_step_is_first_round _ step later.2,
        path_step_is_first_round _ step later.2, prefixEq]

theorem c6_high_preserves_first_round_path (block : Block)
    (prepared : Cryptopals.MD4C6HighOrdered55.highReady block)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds
        (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)) = true := by
  apply List.all_eq_true.mpr
  intro condition member
  obtain ⟨lhsStable, rhsCases⟩ :=
    first_round_c6_high_stable_indices condition member
  have lhs := c6_high_preserves_path_step_bit block prepared
    condition.lhsStep condition.lhsBit lhsStable
  unfold Cryptopals.MD4Path55.holds
  rw [lhs]
  by_cases zero : condition.rhsStep = 49
  · simp only [zero, ↓reduceIte]
    simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
      (List.all_eq_true.mp ready) condition member
  have rhs :
      (Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4C6Bit32Correction55.specialCorrection block)
        condition.rhsStep).getLsbD condition.rhsBit =
      (Cryptopals.MD4Path55.stepWord block condition.rhsStep).getLsbD
        condition.rhsBit := by
    rcases rhsCases with initial | impossible | supported
    · rw [initial, step48_eq_initial_b, step48_eq_initial_b]
    · exact False.elim (zero impossible)
    · exact c6_high_preserves_path_step_bit block prepared
        condition.rhsStep condition.rhsBit supported
  rw [rhs]
  simpa only [Cryptopals.MD4Path55.holds, zero, ↓reduceIte] using
    (List.all_eq_true.mp ready) condition member

theorem c6_high_checked_preserves_first_round_path (block final : Block)
    (accepted : Cryptopals.MD4C6HighOrdered55.correctHighChecked block =
      some final)
    (ready : (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds block) = true) :
    (Cryptopals.MD4Path55.allConditions.take 97).all
      (Cryptopals.MD4Path55.holds final) = true := by
  unfold Cryptopals.MD4C6HighOrdered55.correctHighChecked at accepted
  split_ifs at accepted with met prepared
  · cases accepted
    exact ready
  · cases accepted
    exact c6_high_preserves_first_round_path block prepared ready

theorem source_after_complete_c6_reaches_full_first_round_path
    (initial : Block) :
    ∃ beforeC6 beforeHigh final : Block,
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some final ∧
      (Cryptopals.MD4Path55.allConditions.take 97).all
        (Cryptopals.MD4Path55.holds final) = true := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
      c5Stages, ranB5, ranA6, ranD6, ready⟩ :=
    source_after_complete_d6_reaches_full_first_round_path initial
  obtain ⟨sourceB5, sourceA6, sourceD6, sourceC6,
      sourceRanB5, sourceRanA6, sourceRanD6, shields, _, _, highReady,
      sourceStages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sourceB5 c5Stages sourceStages
  subst sourceB5
  have sameA6 : beforeA6 = sourceA6 :=
    Option.some.inj (ranB5.symm.trans sourceRanB5)
  subst sourceA6
  have sameD6 : beforeD6 = sourceD6 :=
    Option.some.inj (ranA6.symm.trans sourceRanA6)
  subst sourceD6
  have sameC6 : beforeC6 = sourceC6 :=
    Option.some.inj (ranD6.symm.trans sourceRanD6)
  subst sourceC6
  obtain ⟨after28, beforeHigh, first, second, ranLow, _, _⟩ :=
    Cryptopals.MD4C6Ordered55.ready_run_c6_low_stages beforeC6 shields
  have lowReady := c6_low_stages_preserve_first_round_path beforeC6 after28
    beforeHigh first second ready
  have highAfter28 := Cryptopals.MD4C6HighSource55.low_checked_preserves_high_ready
    beforeC6 after28 (28#5) true highReady first
  have highBefore := Cryptopals.MD4C6HighSource55.low_checked_preserves_high_ready
    after28 beforeHigh (29#5) false highAfter28 second
  obtain ⟨final, ranHigh⟩ :=
    Cryptopals.MD4C6HighOrdered55.checked_accepts_ready beforeHigh highBefore
  exact ⟨beforeC6, beforeHigh, final, ranLow, ranHigh,
    c6_high_checked_preserves_first_round_path beforeHigh final ranHigh
      lowReady⟩

theorem step14_eq_c4 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 14 =
      Cryptopals.MD4C5Bit32Correction55.c4Word block := by
  rw [step14_eq_first16_c,
    Cryptopals.MD4C5Bit32Correction55.first_state_trace]
  rfl

theorem step15_eq_b4 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 15 =
      Cryptopals.MD4C5Bit32Correction55.b4Word block := by
  rw [step15_eq_first16_b,
    Cryptopals.MD4C5Bit32Correction55.b4_trace]

theorem step16_eq_a5 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 16 =
      Cryptopals.MD4C5Bit32Correction55.a5Word block := by
  rw [step16_eq_second1,
    Cryptopals.MD4C5Bit32Correction55.a5_trace]

def a5Conditions : List Cryptopals.MD4Path55.BitCondition :=
  Cryptopals.MD4Path55.laterConditions0.take 7

def a5Satisfied (block : Block) : Prop :=
  a5Conditions.all (Cryptopals.MD4Path55.holds block) = true

theorem a5_preserved_by_source_words (before after : Block)
    (c4 : Cryptopals.MD4C5Bit32Correction55.c4Word after =
      Cryptopals.MD4C5Bit32Correction55.c4Word before)
    (b4 : Cryptopals.MD4C5Bit32Correction55.b4Word after =
      Cryptopals.MD4C5Bit32Correction55.b4Word before)
    (a5 : Cryptopals.MD4C5Bit32Correction55.a5Word after =
      Cryptopals.MD4C5Bit32Correction55.a5Word before)
    (prior : a5Satisfied before) : a5Satisfied after := by
  simpa [a5Satisfied, a5Conditions,
    Cryptopals.MD4Path55.laterConditions0,
    Cryptopals.MD4Path55.holds,
    step14_eq_c4, step15_eq_b4, step16_eq_a5,
    c4, b4, a5] using prior

theorem a5_preserved_by_source_bits (before after : Block)
    (c4 : (Cryptopals.MD4C5Bit32Correction55.c4Word after).getLsbD 18 =
      (Cryptopals.MD4C5Bit32Correction55.c4Word before).getLsbD 18)
    (b4 : Cryptopals.MD4C5Bit32Correction55.b4Word after =
      Cryptopals.MD4C5Bit32Correction55.b4Word before)
    (a5 : Cryptopals.MD4C5Bit32Correction55.a5Word after =
      Cryptopals.MD4C5Bit32Correction55.a5Word before)
    (prior : a5Satisfied before) : a5Satisfied after := by
  have same : a5Conditions.all (Cryptopals.MD4Path55.holds after) =
      a5Conditions.all (Cryptopals.MD4Path55.holds before) := by
    have mapped : a5Conditions.map (Cryptopals.MD4Path55.holds after) =
        a5Conditions.map (Cryptopals.MD4Path55.holds before) := by
      apply List.map_congr_left
      intro condition member
      simp [a5Conditions, Cryptopals.MD4Path55.laterConditions0] at member
      rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
      all_goals simp [Cryptopals.MD4Path55.holds,
        step14_eq_c4, step15_eq_b4, step16_eq_a5, b4, a5]
      all_goals change
        (Cryptopals.MD4C5Bit32Correction55.a5Word before).getLsbD 18 =
          (Cryptopals.MD4C5Bit32Correction55.c4Word after).getLsbD 18 ↔
        (Cryptopals.MD4C5Bit32Correction55.a5Word before).getLsbD 18 =
          (Cryptopals.MD4C5Bit32Correction55.c4Word before).getLsbD 18
      all_goals rw [c4]
    simpa [List.all_map] using
      congrArg (fun values : List Bool => values.all id) mapped
  exact same.trans prior

theorem a5_conditions_match_full_path_slice :
    (Cryptopals.MD4Path55.allConditions.drop 97).take 7 =
      a5Conditions := by rfl

theorem a5_targets_are_path_conditions (block : Block)
    (targets : ∀ index, Cryptopals.MD4A5FullLoop55.a5Position index →
      Cryptopals.MD4A5FullLoop55.a5TargetMet block index) :
    a5Satisfied block := by
  have t18 := targets 18 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t19 := targets 19 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t21 := targets 21 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t25 := targets 25 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t26 := targets 26 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t28 := targets 28 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  have t31 := targets 31 (by unfold Cryptopals.MD4A5FullLoop55.a5Position; decide)
  simp [Cryptopals.MD4A5FullLoop55.a5TargetMet,
    Cryptopals.MD4A5FullLoop55.a5TargetBit] at t18 t19 t21 t25 t26 t28 t31
  simp [a5Satisfied, a5Conditions,
    Cryptopals.MD4Path55.laterConditions0,
    Cryptopals.MD4Path55.holds,
    step14_eq_first16_c, step15_eq_first16_b,
    step16_eq_second1,
    Cryptopals.MD4C5Bit32Correction55.a5_trace,
    t18, t19, t21, t25, t26, t28, t31]

theorem a5_preserved_by_first_state_and_prefix1 (before after : Block)
    (sameFirst : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 16)
    (same1 : Cryptopals.MD4SecondRound55.secondPrefix after 1 =
      Cryptopals.MD4SecondRound55.secondPrefix before 1)
    (prior : a5Satisfied before) : a5Satisfied after := by
  simpa [a5Satisfied, a5Conditions,
    Cryptopals.MD4Path55.laterConditions0,
    Cryptopals.MD4Path55.holds,
    step14_eq_first16_c, step15_eq_first16_b,
    step16_eq_second1, sameFirst, same1] using prior

theorem source_reaches_a5_path_after_d5 (initial : Block) :
    a5Satisfied (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) := by
  let first := Cryptopals.MD4FirstMiddleTail55.firstRoundSource initial
  let afterA5 := Cryptopals.MD4A5FullLoop55.runA5 first
  have firstReady :=
    (Cryptopals.MD4FirstMiddleTail55.full_first_round_guards initial).1
  have afterA5Ready :=
    Cryptopals.MD4A5FullLoop55.run_a5_preserves_prepared first firstReady
  have target := a5_targets_are_path_conditions afterA5
    (Cryptopals.MD4A5FullLoop55.run_a5_meets_all_targets first)
  exact a5_preserved_by_first_state_and_prefix1 afterA5
    (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)
    (Cryptopals.MD4D5HighLoop55.complete_d5_loop_preserves_first_round
      afterA5 afterA5Ready.1)
    (Cryptopals.MD4D5HighLoop55.complete_d5_loop_preserves_a5
      afterA5 afterA5Ready.1) target

theorem a5_path_survives_checked_low_c5
    (before after25 after26 : Block)
    (first : Cryptopals.MD4C5LowLoop55.correct25Checked before = some after25)
    (second : Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26)
    (prior : a5Satisfied before) : a5Satisfied after26 := by
  obtain ⟨c4First, b4First, a5First⟩ :=
    Cryptopals.MD4C5LowTo28.checked25_preserves_a5_source_words
      before after25 first
  obtain ⟨c4Second, b4Second, a5Second⟩ :=
    Cryptopals.MD4C5LowTo28.checked26_preserves_a5_source_words
      after25 after26 second
  exact a5_preserved_by_source_words after25 after26
    c4Second b4Second a5Second
      (a5_preserved_by_source_words before after25
        c4First b4First a5First prior)

theorem source_reaches_a5_path_after_low_c5 (initial : Block) :
    ∃ after26 : Block, a5Satisfied after26 ∧
      ∃ after25 after28 final : Block,
        Cryptopals.MD4C5LowLoop55.correct25Checked
          (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) = some after25 ∧
        Cryptopals.MD4C5LowLoop55.correct26Checked after25 = some after26 ∧
        Cryptopals.MD4C5LowTo28.correct28Checked after26 = some after28 ∧
        Cryptopals.MD4C5M14Tail55.correct31Checked
          (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final := by
  obtain ⟨final, _, _, _, _, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨after25, after26, after28, first, second, third, fourth⟩ := stages
  exact ⟨after26,
    a5_path_survives_checked_low_c5 _ _ _ first second
      (source_reaches_a5_path_after_d5 initial),
    after25, after28, final, first, second, third, fourth⟩

theorem source_reaches_a5_path_after_c5_bit28 (initial : Block) :
    ∃ after28 final : Block,
      a5Satisfied after28 ∧
      Cryptopals.MD4C5M14Tail55.correct31Checked
        (Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28) = some final ∧
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) final := by
  obtain ⟨after26, target26, after25, after28, final,
    first, second, third, fourth⟩ :=
    source_reaches_a5_path_after_low_c5 initial
  obtain ⟨c4, b4, a5⟩ :=
    Cryptopals.MD4C5LowTo28.checked28_preserves_a5_source_bits
      after26 after28 third
  exact ⟨after28, final,
    a5_preserved_by_source_bits after26 after28 c4 b4 a5 target26,
    fourth, after25, after26, after28, first, second, third, fourth⟩

theorem source_reaches_a5_path_after_m8_tail (initial : Block) :
    ∃ afterM8 final : Block,
      a5Satisfied afterM8 ∧
      Cryptopals.MD4C5M14Tail55.correct31Checked afterM8 = some final ∧
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) final := by
  obtain ⟨after28, final, target28, fourth, stages⟩ :=
    source_reaches_a5_path_after_c5_bit28 initial
  let afterM8 := Cryptopals.MD4C5M8Loop55.runSignedM8Tail after28
  exact ⟨afterM8, final,
    a5_preserved_by_source_words after28 afterM8
      (Cryptopals.MD4C5M14Tail55.signed_tail_keeps_c4 after28)
      (Cryptopals.MD4C5M14Tail55.signed_tail_keeps_b4 after28)
      (Cryptopals.MD4C5M14Tail55.signed_tail_keeps_a5 after28) target28,
    fourth, stages⟩

theorem source_reaches_a5_path_after_c5 (initial : Block) :
    ∃ final : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) final ∧
      a5Satisfied final := by
  obtain ⟨afterM8, final, prior, fourth, stages⟩ :=
    source_reaches_a5_path_after_m8_tail initial
  obtain ⟨c4, b4, a5⟩ :=
    Cryptopals.MD4C5M14Tail55.checked31_preserves_a5_source_bits
      afterM8 final fourth
  exact ⟨final, stages,
    a5_preserved_by_source_bits afterM8 final c4 b4 a5 prior⟩

theorem step19_eq_second4 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 19 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 4)[1] := by
  rfl

theorem step20_eq_second5 (block : Block) :
    Cryptopals.MD4Path55.stepWord block 20 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 5)[1] := by
  rfl

private theorem second_succ_c (block : Block) (count : Nat) :
    (Cryptopals.MD4SecondRound55.secondPrefix block (count + 1))[2] =
      (Cryptopals.MD4SecondRound55.secondPrefix block count)[1] := by
  change (Cryptopals.MD4.roundStep
    (Cryptopals.MD4SecondRound55.secondPrefix block count) 1 count block)[2] = _
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  rfl

private theorem second_succ_d (block : Block) (count : Nat) :
    (Cryptopals.MD4SecondRound55.secondPrefix block (count + 1))[3] =
      (Cryptopals.MD4SecondRound55.secondPrefix block count)[2] := by
  change (Cryptopals.MD4.roundStep
    (Cryptopals.MD4SecondRound55.secondPrefix block count) 1 count block)[3] = _
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  rfl

private theorem second_succ_a (block : Block) (count : Nat) :
    (Cryptopals.MD4SecondRound55.secondPrefix block (count + 1))[0] =
      (Cryptopals.MD4SecondRound55.secondPrefix block count)[3] := by
  change (Cryptopals.MD4.roundStep
    (Cryptopals.MD4SecondRound55.secondPrefix block count) 1 count block)[0] = _
  rw [Cryptopals.MD4StateShift55.round_step_is_shift]
  rfl

theorem step15_eq_second1_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 15 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 1)[2] := by
  exact (by rfl : Cryptopals.MD4Path55.stepWord block 15 =
    (Cryptopals.MD4SecondRound55.secondPrefix block 0)[1]).trans
      (second_succ_c block 0).symm

theorem step16_eq_second3_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 16 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 3)[3] := by
  exact (step16_eq_second1 block).trans
    ((second_succ_c block 1).symm.trans (second_succ_d block 2).symm)

theorem step15_eq_second3_a (block : Block) :
    Cryptopals.MD4Path55.stepWord block 15 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 3)[0] := by
  exact (step15_eq_second1_c block).trans
    ((second_succ_d block 1).symm.trans (second_succ_a block 2).symm)

def d5Conditions : List Cryptopals.MD4Path55.BitCondition :=
  (Cryptopals.MD4Path55.laterConditions0.drop 7).take 5

def d5Satisfied (block : Block) : Prop :=
  d5Conditions.all (Cryptopals.MD4Path55.holds block) = true

/-- After b5, the state still holds c5 and d5 in its trailing registers. -/
theorem step18_eq_second4_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 18 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 4)[2] := by
  exact (step18_eq_second3 block).trans (second_succ_c block 3).symm

theorem step17_eq_second4_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 4)[3] := by
  exact (step17_eq_second2 block).trans
    ((second_succ_c block 2).symm.trans (second_succ_d block 3).symm)

/-- After a6, the state holds d5, b5, and c5 in the other registers. -/
theorem step17_eq_second5_a (block : Block) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 5)[0] := by
  exact (step17_eq_second4_d block).trans (second_succ_a block 4).symm

theorem step19_eq_second5_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 19 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 5)[2] := by
  exact (step19_eq_second4 block).trans (second_succ_c block 4).symm

theorem step18_eq_second5_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 18 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 5)[3] := by
  exact (step18_eq_second4_c block).trans (second_succ_d block 4).symm

theorem step17_eq_second3_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 17 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 3)[2] := by
  exact (step17_eq_second2 block).trans (second_succ_c block 2).symm

theorem d5_preserved_by_prefix3 (before after : Block)
    (same : Cryptopals.MD4SecondRound55.secondPrefix after 3 =
      Cryptopals.MD4SecondRound55.secondPrefix before 3)
    (prior : d5Satisfied before) : d5Satisfied after := by
  simpa [d5Satisfied, d5Conditions,
    Cryptopals.MD4Path55.laterConditions0, Cryptopals.MD4Path55.holds,
    step15_eq_second3_a, step16_eq_second3_d, step17_eq_second3_c,
    same] using prior

theorem a5_preserved_by_first_state_and_prefix3 (before after : Block)
    (sameFirst : Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 16)
    (same3 : Cryptopals.MD4SecondRound55.secondPrefix after 3 =
      Cryptopals.MD4SecondRound55.secondPrefix before 3)
    (prior : a5Satisfied before) : a5Satisfied after := by
  simpa [a5Satisfied, a5Conditions,
    Cryptopals.MD4Path55.laterConditions0,
    Cryptopals.MD4Path55.holds,
    step14_eq_first16_c, step15_eq_second3_a,
    step16_eq_second3_d, sameFirst, same3] using prior

theorem source_reaches_a5_path_after_b5 (initial : Block) :
    ∃ beforeB5 afterB5 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some afterB5 ∧
      a5Satisfied afterB5 := by
  obtain ⟨beforeB5, beforeA6, _, _, ranB5, _, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  obtain ⟨c5Block, c5Stages, target⟩ :=
    source_reaches_a5_path_after_c5 initial
  have unique := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 c5Block stages c5Stages
  subst c5Block
  exact ⟨beforeB5, beforeA6, stages, ranB5,
    a5_preserved_by_first_state_and_prefix3 beforeB5 beforeA6
      (Cryptopals.MD4B5Ordered55.run_b5_preserves_first_round
        beforeB5 beforeA6 ranB5)
      (Cryptopals.MD4B5Ordered55.run_b5_preserves_through_c5
        beforeB5 beforeA6 ranB5) target⟩

theorem step18_eq_second6_a (block : Block) :
    Cryptopals.MD4Path55.stepWord block 18 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 6)[0] := by
  exact (step18_eq_second5_d block).trans (second_succ_a block 5).symm

theorem step19_eq_second6_d (block : Block) :
    Cryptopals.MD4Path55.stepWord block 19 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 6)[3] := by
  exact (step19_eq_second5_c block).trans (second_succ_d block 5).symm

theorem step20_eq_second6_c (block : Block) :
    Cryptopals.MD4Path55.stepWord block 20 =
      (Cryptopals.MD4SecondRound55.secondPrefix block 6)[2] := by
  exact (step20_eq_second5 block).trans (second_succ_c block 5).symm

/-- The eight conditions established together after the checked b5 run. -/
def c5B5Conditions : List Cryptopals.MD4Path55.BitCondition := [
  ⟨18, 25, true, 17, 25⟩, ⟨18, 26, true, 17, 26⟩,
  ⟨18, 28, true, 17, 28⟩, ⟨18, 29, true, 17, 29⟩,
  ⟨18, 31, true, 17, 31⟩, ⟨19, 28, true, 18, 28⟩,
  ⟨19, 29, false, 49, 0⟩, ⟨19, 31, true, 49, 0⟩]

def c5B5Satisfied (block : Block) : Prop :=
  c5B5Conditions.all (Cryptopals.MD4Path55.holds block) = true

theorem c5_b5_conditions_match_path_slice :
    c5B5Conditions =
      (Cryptopals.MD4Path55.laterConditions0.drop 12) ++
        (Cryptopals.MD4Path55.laterConditions1.take 4) := by
  rfl

/-- The consecutive c5, b5, a6, d6 and c6 entries of the official
    126-condition checker, before its two third-round sign tests. -/
def lateConditionsThroughC6 : List Cryptopals.MD4Path55.BitCondition :=
  (Cryptopals.MD4Path55.laterConditions0.drop 12) ++
    (Cryptopals.MD4Path55.laterConditions1.take 11)

theorem late_conditions_through_c6_have_fifteen :
    lateConditionsThroughC6.length = 15 := by decide

theorem late_conditions_match_full_path_slice :
    (Cryptopals.MD4Path55.allConditions.drop 109).take 15 =
      lateConditionsThroughC6 := by
  rfl

def lateConditionsFromD5ThroughC6 : List Cryptopals.MD4Path55.BitCondition :=
  (Cryptopals.MD4Path55.allConditions.drop 104).take 20

theorem late_conditions_from_d5_have_twenty :
    lateConditionsFromD5ThroughC6.length = 20 := by decide

theorem late_conditions_from_d5_decompose :
    lateConditionsFromD5ThroughC6 =
      d5Conditions ++ lateConditionsThroughC6 := by rfl

def lateConditionsFromA5ThroughC6 : List Cryptopals.MD4Path55.BitCondition :=
  (Cryptopals.MD4Path55.allConditions.drop 97).take 27

theorem late_conditions_from_a5_have_twenty_seven :
    lateConditionsFromA5ThroughC6.length = 27 := by decide

theorem late_conditions_from_a5_decompose :
    lateConditionsFromA5ThroughC6 =
      a5Conditions ++ lateConditionsFromD5ThroughC6 := by rfl

theorem late_conditions_through_c6_decompose :
    lateConditionsThroughC6 = c5B5Conditions ++ [
      ⟨20, 28, false, 49, 0⟩, ⟨20, 29, true, 49, 0⟩,
      ⟨20, 31, false, 49, 0⟩, ⟨21, 28, true, 19, 28⟩,
      ⟨22, 28, true, 21, 28⟩, ⟨22, 29, false, 21, 29⟩,
      ⟨22, 31, false, 21, 31⟩] := by
  rfl

/-- The prefix through b5 stores c5, d5 and b5 in distinct state words. -/
theorem c5_b5_preserved_by_prefix4 (before after : Block)
    (same : Cryptopals.MD4SecondRound55.secondPrefix after 4 =
      Cryptopals.MD4SecondRound55.secondPrefix before 4)
    (prior : c5B5Satisfied before) : c5B5Satisfied after := by
  simpa [c5B5Satisfied, c5B5Conditions, Cryptopals.MD4Path55.holds,
    step17_eq_second4_d, step18_eq_second4_c, step19_eq_second4,
    same] using prior

/-- The following a6 step rotates those same outputs into other registers;
    an accepted d6 edit preserving this state preserves all eight bits. -/
theorem c5_b5_preserved_by_prefix5 (before after : Block)
    (same : Cryptopals.MD4SecondRound55.secondPrefix after 5 =
      Cryptopals.MD4SecondRound55.secondPrefix before 5)
    (prior : c5B5Satisfied before) : c5B5Satisfied after := by
  simpa [c5B5Satisfied, c5B5Conditions, Cryptopals.MD4Path55.holds,
    step17_eq_second5_a, step18_eq_second5_d, step19_eq_second5_c,
    same] using prior

/-- The c6 correction preserves the first three second-round steps and the
    state after six steps. The former retains d5; the latter retains c5/b5. -/
theorem c5_b5_preserved_by_prefix3_and6 (before after : Block)
    (same3 : Cryptopals.MD4SecondRound55.secondPrefix after 3 =
      Cryptopals.MD4SecondRound55.secondPrefix before 3)
    (same6 : Cryptopals.MD4SecondRound55.secondPrefix after 6 =
      Cryptopals.MD4SecondRound55.secondPrefix before 6)
    (prior : c5B5Satisfied before) : c5B5Satisfied after := by
  simpa [c5B5Satisfied, c5B5Conditions, Cryptopals.MD4Path55.holds,
    step17_eq_second3_c, step18_eq_second6_a, step19_eq_second6_d,
    same3, same6] using prior

theorem a6_path_preserved_by_prefix6 (before after : Block)
    (same : Cryptopals.MD4SecondRound55.secondPrefix after 6 =
      Cryptopals.MD4SecondRound55.secondPrefix before 6)
    (prior :
      Cryptopals.MD4Path55.holds before ⟨20, 28, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds before ⟨20, 29, true, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds before ⟨20, 31, false, 49, 0⟩ = true) :
    Cryptopals.MD4Path55.holds after ⟨20, 28, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds after ⟨20, 29, true, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds after ⟨20, 31, false, 49, 0⟩ = true := by
  simpa [Cryptopals.MD4Path55.holds, step20_eq_second6_c, same] using prior

theorem d6_target_is_path_condition (block : Block)
    (target : Cryptopals.MD4D6Ordered55.d6Bit28Met block) :
    Cryptopals.MD4Path55.holds block ⟨21, 28, true, 19, 28⟩ = true := by
  have b5 : (Cryptopals.MD4SecondRound55.secondPrefix block 6)[3] =
      (Cryptopals.MD4SecondRound55.secondPrefix block 4)[1] :=
    (step19_eq_second6_d block).symm.trans (step19_eq_second4 block)
  simpa [Cryptopals.MD4Path55.holds, step21_eq_second6,
    step19_eq_second6_d, Cryptopals.MD4D6Ordered55.d6Bit28Met, b5]
    using target

theorem d6_path_preserved_by_prefix6 (before after : Block)
    (same : Cryptopals.MD4SecondRound55.secondPrefix after 6 =
      Cryptopals.MD4SecondRound55.secondPrefix before 6)
    (prior : Cryptopals.MD4Path55.holds before
      ⟨21, 28, true, 19, 28⟩ = true) :
    Cryptopals.MD4Path55.holds after
      ⟨21, 28, true, 19, 28⟩ = true := by
  simpa [Cryptopals.MD4Path55.holds, step21_eq_second6,
    step19_eq_second6_d, same] using prior

/-- The five c5 correction targets use exactly the path checker's bit
    numbers. This applies to any stage block satisfying the target lemmas. -/
theorem c5_targets_are_path_conditions (block : Block)
    (bit25 : Cryptopals.MD4C5LowLoop55.target block 25)
    (bit26 : Cryptopals.MD4C5LowLoop55.target block 26)
    (bit28 : Cryptopals.MD4C5LowLoop55.target block 28)
    (bit29 : Cryptopals.MD4C5M8Loop55.bit29Met block)
    (bit31 : Cryptopals.MD4C5M14Tail55.bit31Met block) :
    Cryptopals.MD4Path55.holds block ⟨18, 25, true, 17, 25⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨18, 26, true, 17, 26⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨18, 28, true, 17, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨18, 29, true, 17, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨18, 31, true, 17, 31⟩ = true := by
  simp only [Cryptopals.MD4Path55.holds, step18_eq_second3,
    step17_eq_second2, Cryptopals.MD4C5LowLoop55.target,
    Cryptopals.MD4C5M8Loop55.bit29Met,
    Cryptopals.MD4C5M14Tail55.bit31Met] at *
  simp_all

/-- The complete d5 loop's bit-18 and four high-bit targets are the five
    d5 entries immediately preceding c5 in the independent checker. -/
theorem d5_targets_are_path_conditions (block : Block)
    (targets : Cryptopals.MD4C5LowTo28.d5Targets block) :
    Cryptopals.MD4Path55.holds block ⟨17, 18, true, 16, 18⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨17, 25, true, 15, 25⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨17, 26, true, 15, 26⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨17, 28, true, 15, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨17, 31, true, 15, 31⟩ = true := by
  obtain ⟨bit18, high⟩ := targets
  have bit25 := high 25 (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
  have bit26 := high 26 (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
  have bit28 := high 28 (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
  have bit31 := high 31 (by unfold Cryptopals.MD4D5HighLoop55.highPosition; decide)
  simp only [Cryptopals.MD4Path55.holds, step17_eq_second2,
    step16_eq_second1, step15_eq_second1_c,
    Cryptopals.MD4D5HighLoop55.bit18TargetMet,
    Cryptopals.MD4D5HighLoop55.highTargetMet] at *
  simp_all

theorem d5_targets_satisfy_path_slice (block : Block)
    (targets : Cryptopals.MD4C5LowTo28.d5Targets block) :
    d5Satisfied block := by
  obtain ⟨bit18, bit25, bit26, bit28, bit31⟩ :=
    d5_targets_are_path_conditions block targets
  simp [d5Satisfied, d5Conditions, Cryptopals.MD4Path55.laterConditions0,
    bit18, bit25, bit26, bit28, bit31]

theorem source_reaches_d5_path_after_c5 (initial : Block) :
    ∃ afterC5 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) afterC5 ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨17, 18, true, 16, 18⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨17, 25, true, 15, 25⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨17, 26, true, 15, 26⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨17, 28, true, 15, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨17, 31, true, 15, 31⟩ = true := by
  obtain ⟨afterC5, stages, targets⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_d5_targets initial
  obtain ⟨bit18, bit25, bit26, bit28, bit31⟩ :=
    d5_targets_are_path_conditions afterC5 targets
  exact ⟨afterC5, stages, bit18, bit25, bit26, bit28, bit31⟩

/-- Every starting block reaches a c5-corrected stage that satisfies all
    five c5 entries in the independent path checker. -/
theorem source_reaches_c5_path_conditions (initial : Block) :
    ∃ afterC5 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) afterC5 ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨18, 25, true, 17, 25⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨18, 26, true, 17, 26⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨18, 28, true, 17, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨18, 29, true, 17, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds afterC5 ⟨18, 31, true, 17, 31⟩ = true := by
  obtain ⟨afterC5, _, _, _, _, _, bit25, bit26, bit28,
    bit29, bit31, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  obtain ⟨path25, path26, path28, path29, path31⟩ :=
    c5_targets_are_path_conditions afterC5 bit25 bit26 bit28 bit29 bit31
  exact ⟨afterC5, stages, path25, path26, path28, path29, path31⟩

/-- The checked b5 stage's three targets match the independent path checker. -/
theorem b5_targets_are_path_conditions (block : Block)
    (bit28 : Cryptopals.MD4B5Ordered55.b5Bit28Met block)
    (bit29 : Cryptopals.MD4B5Ordered55.b5Bit29Met block)
    (bit31 : Cryptopals.MD4B5Ordered55.b5Bit31Met block) :
    Cryptopals.MD4Path55.holds block ⟨19, 28, true, 18, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨19, 29, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨19, 31, true, 49, 0⟩ = true := by
  simp only [Cryptopals.MD4Path55.holds, step19_eq_second4,
    step18_eq_second3, Cryptopals.MD4B5Ordered55.b5Bit28Met,
    Cryptopals.MD4B5Ordered55.b5Bit29Met,
    Cryptopals.MD4B5Ordered55.b5Bit31Met] at *
  simp_all

/-- The same actual checked b5 run reaches all eight c5/b5 path entries. -/
theorem source_reaches_c5_b5_path_conditions (initial : Block) :
    ∃ beforeB5 afterB5 : Block,
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some afterB5 ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨18, 25, true, 17, 25⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨18, 26, true, 17, 26⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨18, 28, true, 17, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨18, 29, true, 17, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨18, 31, true, 17, 31⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨19, 28, true, 18, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨19, 29, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds afterB5 ⟨19, 31, true, 49, 0⟩ = true := by
  obtain ⟨beforeB5, afterB5, ran, c25, c26, c28, c29, c31,
    b28, b29, b31⟩ :=
    Cryptopals.MD4B5Ordered55.source_through_b5_checked initial
  obtain ⟨p25, p26, p28, p29, p31⟩ :=
    c5_targets_are_path_conditions afterB5 c25 c26 c28 c29 c31
  obtain ⟨q28, q29, q31⟩ :=
    b5_targets_are_path_conditions afterB5 b28 b29 b31
  exact ⟨beforeB5, afterB5, ran, p25, p26, p28, p29, p31,
    q28, q29, q31⟩

/-- The three signed a6 corrections produce precisely the path checker's
    a6[28]=1, a6[29]=0, and a6[31]=1 conditions. -/
theorem a6_targets_are_path_conditions (block : Block)
    (targets : Cryptopals.MD4A6Ordered55.allA6Targets block) :
    Cryptopals.MD4Path55.holds block ⟨20, 28, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨20, 29, true, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨20, 31, false, 49, 0⟩ = true := by
  simp only [Cryptopals.MD4Path55.holds, step20_eq_second5,
    Cryptopals.MD4A6Ordered55.allA6Targets,
    Cryptopals.MD4A6Ordered55.a6BitMet] at *
  simp_all

theorem source_reaches_a6_path_conditions (initial : Block) :
    ∃ afterD6 : Block,
      Cryptopals.MD4Path55.holds afterD6 ⟨20, 28, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds afterD6 ⟨20, 29, true, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds afterD6 ⟨20, 31, false, 49, 0⟩ = true := by
  obtain ⟨_, _, _, afterD6, _, _, _, _, _, targets, _, _⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  exact ⟨afterD6, a6_targets_are_path_conditions afterD6 targets⟩

/-- The c5/b5 path certificate follows the *same* checked source-order
    b5→a6→d6 chain that supplies c6's guards. The uniqueness of the checked
    c5 output identifies the target-bearing block with that chain's input. -/
theorem source_reaches_c5_b5_after_d6 (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      a5Satisfied beforeC6 ∧
      d5Satisfied beforeC6 ∧
      c5B5Satisfied beforeC6 ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields beforeC6 ∧
      Cryptopals.MD4C6HighOrdered55.highReady beforeC6 ∧
      Cryptopals.MD4A6Ordered55.allA6Targets beforeC6 ∧
      Cryptopals.MD4D6Ordered55.d6Bit28Met beforeC6 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    ranB5, ranA6, ranD6, c6Shields, d6Target, a6Targets,
    highReady, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  obtain ⟨c5Block, b5Guards, _, _, _, _,
    target25, target26, target28, target29, target31, c5Stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_next_shields initial
  have sameC5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 c5Block stages c5Stages
  subst c5Block
  obtain ⟨a5Block, a5Stages, a5Targets⟩ :=
    source_reaches_a5_path_after_c5 initial
  have sameA5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 a5Block stages a5Stages
  subst a5Block
  obtain ⟨d5Block, d5Stages, d5Targets⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_c5_d5_targets initial
  have sameD5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 d5Block stages d5Stages
  subst d5Block
  have d5AtB5 : d5Satisfied beforeB5 :=
    d5_targets_satisfy_path_slice beforeB5 d5Targets
  obtain ⟨otherA6, otherRan, b28, b29, b31, sameC5Prefix⟩ :=
    Cryptopals.MD4B5Ordered55.ready_run_b5 beforeB5 b5Guards
  have sameA6 : beforeA6 = otherA6 := Option.some.inj (ranB5.symm.trans otherRan)
  subst otherA6
  have d5AtA6 := d5_preserved_by_prefix3 beforeB5 beforeA6
    sameC5Prefix d5AtB5
  have a5AtA6 := a5_preserved_by_first_state_and_prefix3
    beforeB5 beforeA6
    (Cryptopals.MD4B5Ordered55.run_b5_preserves_first_round
      beforeB5 beforeA6 ranB5) sameC5Prefix a5Targets
  have a5AtD6 := a5_preserved_by_first_state_and_prefix3
    beforeA6 beforeD6
    (Cryptopals.MD4A6Ordered55.run_a6_preserves_first_round
      beforeA6 beforeD6 ranA6)
    (Cryptopals.MD4A6Ordered55.run_a6_preserves_through_c5
      beforeA6 beforeD6 ranA6) a5AtA6
  have a5AtC6 := a5_preserved_by_first_state_and_prefix3
    beforeD6 beforeC6
    (Cryptopals.MD4D6Ordered55.checked_preserves_first_round
      beforeD6 beforeC6 ranD6)
    (Cryptopals.MD4D6Ordered55.checked_preserves_through_c5
      beforeD6 beforeC6 ranD6) a5AtD6
  have d5AtD6 := d5_preserved_by_prefix3 beforeA6 beforeD6
    (Cryptopals.MD4A6Ordered55.run_a6_preserves_through_c5
      beforeA6 beforeD6 ranA6) d5AtA6
  have d5AtC6 := d5_preserved_by_prefix3 beforeD6 beforeC6
    (Cryptopals.MD4D6Ordered55.checked_preserves_through_c5
      beforeD6 beforeC6 ranD6) d5AtD6
  have c25 := Cryptopals.MD4B5Ordered55.c5_targets_of_same_through_c5
    beforeB5 beforeA6 sameC5Prefix 25 target25
  have c26 := Cryptopals.MD4B5Ordered55.c5_targets_of_same_through_c5
    beforeB5 beforeA6 sameC5Prefix 26 target26
  have c28 := Cryptopals.MD4B5Ordered55.c5_targets_of_same_through_c5
    beforeB5 beforeA6 sameC5Prefix 28 target28
  have c29 := Cryptopals.MD4B5Ordered55.c5_targets_of_same_through_c5
    beforeB5 beforeA6 sameC5Prefix 29 target29
  have c31 := Cryptopals.MD4B5Ordered55.c5_targets_of_same_through_c5
    beforeB5 beforeA6 sameC5Prefix 31 target31
  obtain ⟨p25, p26, p28, p29, p31⟩ :=
    c5_targets_are_path_conditions beforeA6 c25 c26 c28 c29 c31
  obtain ⟨q28, q29, q31⟩ :=
    b5_targets_are_path_conditions beforeA6 b28 b29 b31
  have afterB5 : c5B5Satisfied beforeA6 := by
    simp [c5B5Satisfied, c5B5Conditions,
      p25, p26, p28, p29, p31, q28, q29, q31]
  have afterA6 : c5B5Satisfied beforeD6 :=
    c5_b5_preserved_by_prefix4 beforeA6 beforeD6
      (Cryptopals.MD4A6Ordered55.run_a6_preserves_through_b5
        beforeA6 beforeD6 ranA6) afterB5
  have afterD6 : c5B5Satisfied beforeC6 :=
    c5_b5_preserved_by_prefix5 beforeD6 beforeC6
      (Cryptopals.MD4D6Ordered55.checked_preserves_through_a6
        beforeD6 beforeC6 ranD6) afterA6
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    stages, ranB5, ranA6, ranD6, a5AtC6, d5AtC6, afterD6,
    c6Shields, highReady, a6Targets, d6Target⟩

/-- The three source-order c6 targets are exactly the three c6 entries in
    the 126-condition path checker, with no bit-number translation left open. -/
theorem c6_targets_are_path_conditions (block : Block)
    (low : Cryptopals.MD4C6Ordered55.allC6LowTargets block)
    (high : Cryptopals.MD4C6Ordered55.c6BitMet block (31#5) false) :
    Cryptopals.MD4Path55.holds block ⟨22, 28, true, 21, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨22, 29, false, 21, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds block ⟨22, 31, false, 21, 31⟩ = true := by
  obtain ⟨low28, low29⟩ := low
  simp only [Cryptopals.MD4Path55.holds, step22_eq_second7,
    step21_eq_second6, Cryptopals.MD4C6Ordered55.c6BitMet] at *
  simp_all

/-- Fifteen of the implemented path bits now hold on one final prepared
    block for every initial message, after the complete checked c5→c6 chain. -/
theorem source_reaches_c5_b5_c6_same_block (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 beforeHigh prepared : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some prepared ∧
      Cryptopals.MD4C6Ordered55.allC6LowShields beforeC6 ∧
      a5Satisfied prepared ∧
      d5Satisfied prepared ∧
      c5B5Satisfied prepared ∧
      Cryptopals.MD4Path55.holds prepared ⟨20, 28, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨20, 29, true, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨20, 31, false, 49, 0⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨21, 28, true, 19, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 28, true, 21, 28⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 29, false, 21, 29⟩ = true ∧
      Cryptopals.MD4Path55.holds prepared ⟨22, 31, false, 21, 31⟩ = true := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    c5Stages, ranB5, ranA6, ranD6, a5Prior, d5Prior, prior,
    shields, highReady, a6Targets, d6Target⟩ :=
    source_reaches_c5_b5_after_d6 initial
  obtain ⟨beforeHigh, prepared, ranLow, ranHigh,
    lowTargets, highTarget, same6⟩ :=
    Cryptopals.MD4C6HighSource55.ready_run_complete_c6
      beforeC6 shields highReady
  have low3 := Cryptopals.MD4C6Ordered55.run_c6_low_preserves_through_c5
    beforeC6 beforeHigh ranLow
  have high3 := Cryptopals.MD4C6HighOrdered55.checked_preserves_through_c5
    beforeHigh prepared ranHigh
  have same3 := high3.trans low3
  have lowFirst := Cryptopals.MD4C6Ordered55.run_c6_low_preserves_first_round
    beforeC6 beforeHigh ranLow
  have highFirst := Cryptopals.MD4C6HighOrdered55.checked_preserves_first_round
    beforeHigh prepared ranHigh
  have a5Final := a5_preserved_by_first_state_and_prefix3
    beforeC6 prepared (highFirst.trans lowFirst) same3 a5Prior
  have d5Final := d5_preserved_by_prefix3 beforeC6 prepared same3 d5Prior
  have c5b5 := c5_b5_preserved_by_prefix3_and6 beforeC6 prepared
    same3 same6 prior
  obtain ⟨a28, a29, a31⟩ := a6_path_preserved_by_prefix6
    beforeC6 prepared same6
      (a6_targets_are_path_conditions beforeC6 a6Targets)
  have d28 := d6_path_preserved_by_prefix6 beforeC6 prepared same6
    (d6_target_is_path_condition beforeC6 d6Target)
  obtain ⟨path28, path29, path31⟩ :=
    c6_targets_are_path_conditions prepared lowTargets highTarget
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, prepared,
    c5Stages, ranB5, ranA6, ranD6, ranLow, ranHigh,
    shields, a5Final, d5Final, c5b5, a28, a29, a31, d28,
    path28, path29, path31⟩

theorem source_reaches_fifteen_actual_path_conditions (initial : Block) :
    ∃ prepared : Block,
      lateConditionsThroughC6.all
        (Cryptopals.MD4Path55.holds prepared) = true := by
  obtain ⟨_, _, _, _, _, prepared, _, _, _, _, _, _, _, _, _, firstEight,
    a28, a29, a31, d28,
    c28, c29, c31⟩ := source_reaches_c5_b5_c6_same_block initial
  refine ⟨prepared, ?_⟩
  rw [late_conditions_through_c6_decompose, List.all_append]
  unfold c5B5Satisfied at firstEight
  simp [firstEight, a28, a29, a31, d28, c28, c29, c31]

/-- The d5 through c6 slice holds on one final, checked source-order block. -/
theorem source_reaches_twenty_actual_path_conditions (initial : Block) :
    ∃ prepared : Block,
      lateConditionsFromD5ThroughC6.all
        (Cryptopals.MD4Path55.holds prepared) = true := by
  obtain ⟨_, _, _, _, _, prepared, _, _, _, _, _, _, _, _, d5, firstEight,
    a28, a29, a31, d28,
    c28, c29, c31⟩ := source_reaches_c5_b5_c6_same_block initial
  refine ⟨prepared, ?_⟩
  rw [late_conditions_from_d5_decompose, List.all_append]
  unfold d5Satisfied at d5
  unfold c5B5Satisfied at firstEight
  simp [d5, late_conditions_through_c6_decompose,
    firstEight, a28, a29, a31, d28, c28, c29, c31]

theorem source_reaches_twenty_seven_actual_path_conditions (initial : Block) :
    ∃ prepared : Block,
      lateConditionsFromA5ThroughC6.all
        (Cryptopals.MD4Path55.holds prepared) = true := by
  obtain ⟨_, _, _, _, _, prepared, _, _, _, _, _, _, _, a5, d5, firstEight,
    a28, a29, a31, d28,
    c28, c29, c31⟩ := source_reaches_c5_b5_c6_same_block initial
  refine ⟨prepared, ?_⟩
  rw [late_conditions_from_a5_decompose, List.all_append,
    late_conditions_from_d5_decompose, List.all_append]
  unfold a5Satisfied at a5
  unfold d5Satisfied at d5
  unfold c5B5Satisfied at firstEight
  simp [a5, d5, late_conditions_through_c6_decompose,
    firstEight, a28, a29, a31, d28, c28, c29, c31]

theorem first_124_path_decompose :
    Cryptopals.MD4Path55.allConditions.take 124 =
      Cryptopals.MD4Path55.allConditions.take 97 ++
        lateConditionsFromA5ThroughC6 := by rfl

theorem source_checked_chain_reaches_first_124_path_conditions
    (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 beforeHigh prepared : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial) beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 = some beforeC6 ∧
      Cryptopals.MD4C6Ordered55.runC6LowChecked beforeC6 = some beforeHigh ∧
      Cryptopals.MD4C6HighOrdered55.correctHighChecked beforeHigh =
        some prepared ∧
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, prepared,
    c5Stages, ranB5, ranA6, ranD6, ranLow, ranHigh, shields,
    a5, d5, firstEight, a28, a29, a31, d28, c28, c29, c31⟩ :=
    source_reaches_c5_b5_c6_same_block initial
  obtain ⟨sourceB5, sourceA6, sourceD6, sourceC6,
      sourceStages, sourceRanB5, sourceRanA6, sourceRanD6, ready⟩ :=
    source_after_complete_d6_reaches_full_first_round_path initial
  have sameB5 := Cryptopals.MD4C6ShieldSource55.c5_stages_unique
    _ beforeB5 sourceB5 c5Stages sourceStages
  subst sourceB5
  have sameA6 : beforeA6 = sourceA6 :=
    Option.some.inj (ranB5.symm.trans sourceRanB5)
  subst sourceA6
  have sameD6 : beforeD6 = sourceD6 :=
    Option.some.inj (ranA6.symm.trans sourceRanA6)
  subst sourceD6
  have sameC6 : beforeC6 = sourceC6 :=
    Option.some.inj (ranD6.symm.trans sourceRanD6)
  subst sourceC6
  obtain ⟨after28, otherHigh, first, second, otherLow, _, _⟩ :=
    Cryptopals.MD4C6Ordered55.ready_run_c6_low_stages beforeC6 shields
  have sameHigh : otherHigh = beforeHigh :=
    Option.some.inj (otherLow.symm.trans ranLow)
  subst otherHigh
  have lowReady := c6_low_stages_preserve_first_round_path beforeC6 after28
    beforeHigh first second ready
  have fullReady := c6_high_checked_preserves_first_round_path beforeHigh
    prepared ranHigh lowReady
  have late : lateConditionsFromA5ThroughC6.all
      (Cryptopals.MD4Path55.holds prepared) = true := by
    rw [late_conditions_from_a5_decompose, List.all_append,
      late_conditions_from_d5_decompose, List.all_append]
    unfold a5Satisfied at a5
    unfold d5Satisfied at d5
    unfold c5B5Satisfied at firstEight
    simp [a5, d5, late_conditions_through_c6_decompose,
      firstEight, a28, a29, a31, d28, c28, c29, c31]
  refine ⟨beforeB5, beforeA6, beforeD6, beforeC6, beforeHigh, prepared,
    c5Stages, ranB5, ranA6, ranD6, ranLow, ranHigh, ?_⟩
  rw [first_124_path_decompose, List.all_append]
  simp [fullReady, late]

theorem source_reaches_first_124_actual_path_conditions (initial : Block) :
    ∃ prepared : Block,
      (Cryptopals.MD4Path55.allConditions.take 124).all
        (Cryptopals.MD4Path55.holds prepared) = true := by
  obtain ⟨_, _, _, _, _, prepared, _, _, _, _, _, _, ready⟩ :=
    source_checked_chain_reaches_first_124_path_conditions initial
  exact ⟨prepared, ready⟩

end Cryptopals.MD4PathBridge55
