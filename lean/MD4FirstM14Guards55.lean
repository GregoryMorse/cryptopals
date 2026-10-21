import MD4FirstLowGuards55

set_option autoImplicit false

namespace Cryptopals.MD4FirstM14Guards55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4TargetBits55
open Cryptopals.MD4FirstLowGuards55
open Cryptopals.MD4C5Bit32Correction55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def selectorMask : Word := bit 19 ||| bit 21

/-- The Python and C# source ORs bits 0–14, 17, 23, 24 and 30 into d4. -/
def d4ForcedOnes : Word := 0x41827fff

theorem d4_forced_ones_exact : d4ForcedOnes =
    (List.range 15).foldl (fun mask index => mask ||| bit index) (0 : Word) |||
      bit 17 ||| bit 23 ||| bit 24 ||| bit 30 := by
  decide +kernel

/-- The exact source d4 target when Naito and multi-step modes are enabled. -/
def d4Target (raw a4 : Word) : Word :=
  let first := raw &&& ~~~(bit 22 ||| bit 25 ||| bit 29)
  let second := first ||| bit 26 ||| bit 28 ||| bit 31
  let third := align second a4 selectorMask
  let fourth := third ||| bit 16
  fourth ||| d4ForcedOnes

theorem d4_target_forces_naito_shield (raw a4 : Word) :
    d4Target raw a4 &&& d4ForcedOnes = d4ForcedOnes := by
  unfold d4Target
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases d4ForcedOnes.getLsbD index <;> simp

/-- The exact source c4 target when Naito and multi-step modes are enabled. -/
def c4Target (raw d4 : Word) : Word :=
  let first := raw &&& ~~~(bit 26 ||| bit 28 ||| bit 29)
  let second := first ||| bit 22 ||| bit 25
  let third := align second d4 (bit 18)
  third &&& ~~~selectorMask

/-- The exact source b4 target when Naito and multi-step modes are enabled. -/
def b4Target (raw c4 d4 : Word) : Word :=
  let first := raw ||| bit 25 ||| bit 26 ||| bit 28
  let second := first &&& ~~~(bit 18 ||| bit 29)
  let third := align second c4 (bit 25)
  let fourth := align third c4 (bit 31)
  align fourth d4 selectorMask

theorem d4_target_selector (raw a4 : Word) :
    d4Target raw a4 &&& selectorMask = a4 &&& selectorMask := by
  unfold d4Target
  rw [set_disjoint _ d4ForcedOnes selectorMask (by decide +kernel)]
  rw [set_disjoint _ (bit 16) selectorMask (by decide +kernel)]
  exact align_mask _ a4 selectorMask

theorem c4_target_selector (raw d4 : Word) :
    c4Target raw d4 &&& selectorMask = 0 := by
  unfold c4Target
  exact clear_mask _ selectorMask

theorem b4_target_selector (raw c4 d4 : Word) :
    b4Target raw c4 d4 &&& selectorMask = d4 &&& selectorMask := by
  unfold b4Target
  exact align_mask _ d4 selectorMask

/-- Start from any first-round prefix through a4. The later target writes
    follow the source's d4, c4 and b4 operations exactly. -/
def afterD4 (block : Block) : Block :=
  forceFirstRoundStep Cryptopals.MD4.initial block ⟨13, by decide⟩
    (d4Target (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
      (firstRoundPrefix Cryptopals.MD4.initial block 13)[1])

def afterC4 (block : Block) : Block :=
  let prior := afterD4 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨14, by decide⟩
    (c4Target (firstRoundPrefix Cryptopals.MD4.initial prior 15)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 14)[1])

def preparedM14 (block : Block) : Block :=
  let prior := afterC4 block
  forceFirstRoundStep Cryptopals.MD4.initial prior ⟨15, by decide⟩
    (b4Target (firstRoundPrefix Cryptopals.MD4.initial prior 16)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 15)[1]
      (firstRoundPrefix Cryptopals.MD4.initial prior 14)[1])

private theorem next_first_round_second (block : Block) (step : Nat) :
    (firstRoundPrefix Cryptopals.MD4.initial block (step + 1))[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block step)[1] := by
  rw [Cryptopals.MD4StateShift55.first_prefix_succ_is_shift]
  rfl

private theorem after_d4_keeps_prefix13 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 13 =
      firstRoundPrefix Cryptopals.MD4.initial block 13 := by
  unfold afterD4
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    block ⟨13, by decide⟩ _ 13 (by decide)

private theorem after_c4_keeps_prefix14 (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 14 =
      firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 14 := by
  unfold afterC4
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    (afterD4 block) ⟨14, by decide⟩ _ 14 (by decide)

private theorem prepared_m14_keeps_prefix (block : Block) (count : Nat)
    (early : count ≤ 15) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) count =
      firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) count := by
  unfold preparedM14
  exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
    (afterC4 block) ⟨15, by decide⟩ _ count early

theorem prepared_m14_keeps_first_thirteen (block : Block) :
    firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 13 =
      firstRoundPrefix Cryptopals.MD4.initial block 13 := by
  calc
    _ = firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 13 :=
      prepared_m14_keeps_prefix block 13 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 13 := by
      unfold afterC4
      exact force_first_round_step_preserves_prefix Cryptopals.MD4.initial
        (afterD4 block) ⟨14, by decide⟩ _ 13 (by decide)
    _ = firstRoundPrefix Cryptopals.MD4.initial block 13 :=
      after_d4_keeps_prefix13 block

private theorem prepared_m14_d4 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[1] =
      d4Target (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
        (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] := by
  rw [prepared_m14_keeps_prefix block 14 (by decide),
    after_c4_keeps_prefix14]
  unfold afterD4
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    block ⟨13, by decide⟩ _

theorem prepared_m14_d4_shield (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[1]
        &&& d4ForcedOnes = d4ForcedOnes := by
  rw [prepared_m14_d4]
  exact d4_target_forces_naito_shield _ _

private theorem prepared_m14_c4 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 15)[1] =
      c4Target (firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 15)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 14)[1] := by
  rw [prepared_m14_keeps_prefix block 15 (by decide)]
  unfold afterC4
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    (afterD4 block) ⟨14, by decide⟩ _

private theorem prepared_m14_b4 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 16)[1] =
      b4Target (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 16)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 15)[1]
        (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 14)[1] := by
  unfold preparedM14
  exact force_first_round_step_forces_output Cryptopals.MD4.initial
    (afterC4 block) ⟨15, by decide⟩ _

private theorem prepared_m14_a4 (block : Block) :
    (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[2] =
      (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] := by
  rw [prepared_m14_keeps_prefix block 14 (by decide),
    after_c4_keeps_prefix14]
  exact (next_first_round_second (afterD4 block) 13).trans
    (congrArg (fun state : Cryptopals.MD4.State => state[1])
      (after_d4_keeps_prefix13 block))

private theorem prepared_m14_output_shields (block : Block) :
    let final := preparedM14 block
    (firstRoundPrefix Cryptopals.MD4.initial final 15)[1] &&& selectorMask = 0 ∧
      (firstRoundPrefix Cryptopals.MD4.initial final 14)[1] &&& selectorMask =
        (firstRoundPrefix Cryptopals.MD4.initial final 14)[2] &&& selectorMask ∧
      (firstRoundPrefix Cryptopals.MD4.initial final 16)[1] &&& selectorMask =
        (firstRoundPrefix Cryptopals.MD4.initial final 14)[1] &&& selectorMask := by
  constructor
  · calc
      (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 15)[1] &&&
          selectorMask =
          c4Target (firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 15)[1]
            (firstRoundPrefix Cryptopals.MD4.initial (afterD4 block) 14)[1]
            &&& selectorMask := congrArg (fun word : Word => word &&& selectorMask)
              (prepared_m14_c4 block)
      _ = 0 := c4_target_selector _ _
  constructor
  · calc
      (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[1] &&&
          selectorMask =
          d4Target (firstRoundPrefix Cryptopals.MD4.initial block 14)[1]
            (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] &&&
            selectorMask := congrArg (fun word : Word => word &&& selectorMask)
              (prepared_m14_d4 block)
      _ = (firstRoundPrefix Cryptopals.MD4.initial block 13)[1] &&&
            selectorMask := d4_target_selector _ _
      _ = (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[2] &&&
            selectorMask := congrArg (fun word : Word => word &&& selectorMask)
              (prepared_m14_a4 block).symm
  · calc
      (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 16)[1] &&&
          selectorMask =
          b4Target (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 16)[1]
            (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 15)[1]
            (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 14)[1]
            &&& selectorMask := congrArg (fun word : Word => word &&& selectorMask)
              (prepared_m14_b4 block)
      _ = (firstRoundPrefix Cryptopals.MD4.initial (afterC4 block) 14)[1] &&&
            selectorMask := b4_target_selector _ _ _
      _ = (firstRoundPrefix Cryptopals.MD4.initial (preparedM14 block) 14)[1] &&&
            selectorMask := congrArg
              (fun state : Cryptopals.MD4.State => state[1] &&& selectorMask)
              (prepared_m14_keeps_prefix block 14 (by decide)).symm

/-- The exact source d4/c4/b4 writes establish the first three m14 selector
    relations simultaneously for bits 19 and 21, for any earlier a4 output. -/
theorem prepared_m14_source_shields (block : Block) :
    let final := preparedM14 block
    let prior := firstRoundPrefix Cryptopals.MD4.initial final 14
    c4Word final &&& selectorMask = 0 ∧
      prior[1] &&& selectorMask = prior[2] &&& selectorMask ∧
      b4Word final &&& selectorMask = prior[1] &&& selectorMask := by
  simpa only [c4_trace, b4_trace] using prepared_m14_output_shields block

/-- The first three m14 selector relations reside entirely in the final
    first-round register state. This makes their later preservation direct. -/
def selectorCore (block : Block) : Prop :=
  let state := firstRoundPrefix Cryptopals.MD4.initial block 16
  state[2] &&& selectorMask = 0 ∧
    state[3] &&& selectorMask = state[0] &&& selectorMask ∧
    state[1] &&& selectorMask = state[3] &&& selectorMask

theorem selector_core_iff_source_shields (block : Block) :
    selectorCore block ↔
      let prior := firstRoundPrefix Cryptopals.MD4.initial block 14
      c4Word block &&& selectorMask = 0 ∧
        prior[1] &&& selectorMask = prior[2] &&& selectorMask ∧
        b4Word block &&& selectorMask = prior[1] &&& selectorMask := by
  unfold selectorCore
  rw [first_state_trace]
  simp

theorem prepared_m14_selector_core (block : Block) :
    selectorCore (preparedM14 block) := by
  exact (selector_core_iff_source_shields _).2
    (prepared_m14_source_shields block)

/-- The signed a5 edit repairs m1–m4 and leaves the entire final first-round
    state unchanged, so it preserves both m14 selector positions. -/
theorem a5_repair_preserves_selector_core (block : Block) (index : Nat)
    (ready : selectorCore block) :
    selectorCore (Cryptopals.MD4A5Selector55.repairA5Step block index) := by
  unfold selectorCore at ready ⊢
  rw [Cryptopals.MD4A5Selector55.repairA5Step,
    Cryptopals.MD4PrefixRepair55.repair_m0_preserves_rest_of_first_round
      Cryptopals.MD4.initial block
      (Cryptopals.MD4A5Selector55.signedA5M0 block index)
      16 (by decide)]
  exact ready

theorem a5_edits_preserve_selector_core (edits : List (Nat × Bool)) :
    ∀ (block : Block), selectorCore block →
      selectorCore (Cryptopals.MD4A5Selector55.applyA5Edits block edits) := by
  induction edits with
  | nil =>
      intro block ready
      simpa [Cryptopals.MD4A5Selector55.applyA5Edits] using ready
  | cons edit rest ih =>
      intro block ready
      have next : selectorCore
          (Cryptopals.MD4A5Selector55.applyA5Edit block edit) := by
        unfold Cryptopals.MD4A5Selector55.applyA5Edit
        split_ifs
        · exact a5_repair_preserves_selector_core block edit.1 ready
        · exact ready
      change selectorCore (Cryptopals.MD4A5Selector55.applyA5Edits
        (Cryptopals.MD4A5Selector55.applyA5Edit block edit) rest)
      exact ih _ next

theorem d5_loop_preserves_selector_core (block : Block)
    (guards : Cryptopals.MD4D5M1Correction55.selectorGuards block)
    (ready : selectorCore block) :
    selectorCore (Cryptopals.MD4D5HighLoop55.runCompleteD5 block) := by
  unfold selectorCore at ready ⊢
  rw [Cryptopals.MD4D5HighLoop55.complete_d5_loop_preserves_first_round
    block guards]
  exact ready

/-- The source-established first-round relations give both production m14
    guard sets once the a5 loop establishes its matching bits 19 and 21. -/
theorem m14_guards_of_selector_core (block : Block)
    (core : selectorCore block)
    (a5Matches : a5Word block &&& selectorMask =
      b4Word block &&& selectorMask) :
    Cryptopals.MD4C5Bit29Correction55.prepared block ∧
      Cryptopals.MD4C5M14Tail55.selectorShields block := by
  obtain ⟨c4Zero, d4Matches, b4Matches⟩ :=
    (selector_core_iff_source_shields block).1 core
  have atMask (selected : Word)
      (included : selectorMask &&& selected = selected) :
      c4Word block &&& selected = 0 ∧
        (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& selected =
          (firstRoundPrefix Cryptopals.MD4.initial block 14)[2] &&& selected ∧
        b4Word block &&& selected =
          (firstRoundPrefix Cryptopals.MD4.initial block 14)[1] &&& selected ∧
        a5Word block &&& selected = b4Word block &&& selected := by
    have zero : c4Word block &&& selected = 0 := by
      have projected := masked_eq_of_included (c4Word block) 0
        selectorMask selected included (by simpa using c4Zero)
      simpa using projected
    exact ⟨zero,
      masked_eq_of_included _ _ _ _ included d4Matches,
      masked_eq_of_included _ _ _ _ included b4Matches,
      masked_eq_of_included _ _ _ _ included a5Matches⟩
  have at19 := atMask Cryptopals.MD4C5Bit29Correction55.mask19
    (by decide +kernel)
  have at21 := atMask Cryptopals.MD4C5Bit32Correction55.mask21
    (by decide +kernel)
  exact ⟨at19, at21⟩

theorem prepared_m14_preserves_low_guard (block : Block)
    (bitIndex : BitVec 5)
    (ready : Cryptopals.MD4C5LowLoop55.guards block bitIndex) :
    Cryptopals.MD4C5LowLoop55.guards (preparedM14 block) bitIndex := by
  have d4 : Cryptopals.MD4C5LowLoop55.guards (afterD4 block) bitIndex := by
    unfold afterD4
    exact later_force_preserves_low_guard block ⟨13, by decide⟩
      (by decide) _ bitIndex ready
  have c4 : Cryptopals.MD4C5LowLoop55.guards (afterC4 block) bitIndex := by
    unfold afterC4
    exact later_force_preserves_low_guard (afterD4 block)
      ⟨14, by decide⟩ (by decide) _ bitIndex d4
  unfold preparedM14
  exact later_force_preserves_low_guard (afterC4 block)
    ⟨15, by decide⟩ (by decide) _ bitIndex c4

theorem prepared_m14_preserves_d5_prepared (block : Block)
    (ready : Cryptopals.MD4A5Selector55.preparedForD5 block) :
    Cryptopals.MD4A5Selector55.preparedForD5 (preparedM14 block) := by
  have d4 : Cryptopals.MD4A5Selector55.preparedForD5 (afterD4 block) := by
    unfold afterD4
    exact later_force_preserves_d5_prepared block ⟨13, by decide⟩
      (by decide) _ ready
  have c4 : Cryptopals.MD4A5Selector55.preparedForD5 (afterC4 block) := by
    unfold afterC4
    exact later_force_preserves_d5_prepared (afterD4 block)
      ⟨14, by decide⟩ (by decide) _ d4
  unfold preparedM14
  exact later_force_preserves_d5_prepared (afterC4 block)
    ⟨15, by decide⟩ (by decide) _ c4

/-- The modeled a1–b2 prefix, arbitrary source-order m8–m12 target writes,
    and exact d4/c4/b4 source targets jointly establish the d5 guards,
    both low c5 guards, and the m14 first-round selector core. -/
theorem first_round_source_guards (block : Block)
    (middle : List (Fin 16 × (Block → Word)))
    (positions : ∀ edit ∈ middle,
      8 ≤ edit.1.val ∧ edit.1.val ≤ 12) :
    let final := preparedM14 (applyLaterEdits (firstEight block) middle)
    Cryptopals.MD4A5Selector55.preparedForD5 final ∧
      Cryptopals.MD4C5LowLoop55.guards final (9#5) ∧
      Cryptopals.MD4C5LowLoop55.guards final (10#5) ∧
      selectorCore final := by
  let prior := applyLaterEdits (firstEight block) middle
  have later : ∀ edit ∈ middle, 8 ≤ edit.1.val := by
    intro edit member
    exact (positions edit member).1
  obtain ⟨d5Ready, low25, low26⟩ := first_round_guards block middle later
  exact ⟨prepared_m14_preserves_d5_prepared prior d5Ready,
    prepared_m14_preserves_low_guard prior (9#5) low25,
    prepared_m14_preserves_low_guard prior (10#5) low26,
    prepared_m14_selector_core prior⟩

/-- After the source first-round path, only the a5/b4 bit-19/21 relation
    remains for the two m14 branches. Its source-order a5 proof is separate. -/
theorem first_round_then_a5_d5_c5_of_a5_match (block : Block)
    (middle : List (Fin 16 × (Block → Word)))
    (positions : ∀ edit ∈ middle,
      8 ≤ edit.1.val ∧ edit.1.val ≤ 12)
    (a5Edits : List (Nat × Bool))
    (valid : ∀ edit ∈ a5Edits,
      Cryptopals.MD4A5Selector55.allowedA5Bit edit.1)
    (a5Matches :
      let first := preparedM14 (applyLaterEdits (firstEight block) middle)
      let afterA5 := Cryptopals.MD4A5Selector55.applyA5Edits first a5Edits
      let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
      a5Word afterD5 &&& selectorMask = b4Word afterD5 &&& selectorMask) :
    ∃ final,
      Cryptopals.MD4C5LowLoop55.target final 25 ∧
      Cryptopals.MD4C5LowLoop55.target final 26 ∧
      Cryptopals.MD4C5LowLoop55.target final 28 ∧
      Cryptopals.MD4C5M8Loop55.bit29Met final ∧
      Cryptopals.MD4C5M14Tail55.bit31Met final ∧
      Cryptopals.MD4C5LowTo28.d5Targets final := by
  let first := preparedM14 (applyLaterEdits (firstEight block) middle)
  let afterA5 := Cryptopals.MD4A5Selector55.applyA5Edits first a5Edits
  let afterD5 := Cryptopals.MD4D5HighLoop55.runCompleteD5 afterA5
  obtain ⟨d5Ready, low25, low26, firstCore⟩ :=
    first_round_source_guards block middle positions
  have prepared : Cryptopals.MD4A5Selector55.preparedForD5 afterA5 :=
    Cryptopals.MD4A5Selector55.apply_a5_edits_preserves_prepared
      a5Edits first valid d5Ready
  have postCore : selectorCore afterD5 :=
    d5_loop_preserves_selector_core afterA5 prepared.1
      (a5_edits_preserve_selector_core a5Edits first firstCore)
  obtain ⟨ready28, shields31⟩ :=
    m14_guards_of_selector_core afterD5 postCore a5Matches
  exact Cryptopals.MD4C5LowTo28.complete_a5_d5_then_c5_from_initial_low_guards first
    a5Edits valid d5Ready low25 low26 ready28 shields31

end Cryptopals.MD4FirstM14Guards55
