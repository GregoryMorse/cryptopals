import MD4D5Bit18Work55
import MD4HostB5Replay55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Uncached local guard schedules and the three literal B5 word edits.
Forward/inverse MD4 word steps are separate from word/bit/control units. -/
namespace Cryptopals.MD4B5LocalWork55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev WordReport := MD4StepWork55.Report Word
abbrev Check := MD4StepWork55.Report Bool

attribute [local irreducible] firstRoundPrefix

def c3 (prior : MD4.State) (m10 : Word) : WordReport :=
  ⟨forwardFirst prior[0] prior[1] prior[2] prior[3] m10 11, 1, 0⟩

def b3 (prior : MD4.State) (m10 m11 : Word) : WordReport :=
  let third := c3 prior m10
  ⟨forwardFirst prior[3] third.value prior[1] prior[2] m11 19,
    third.forward + 1, third.inverse⟩

def a4 (prior : MD4.State) (m10 m11 m12 : Word) : WordReport :=
  let fourth := b3 prior m10 m11
  let third := c3 prior m10
  ⟨forwardFirst prior[2] fourth.value third.value prior[1] m12 3,
    fourth.forward + third.forward + 1, fourth.inverse + third.inverse⟩

def d4 (prior : MD4.State) (m10 m11 m12 m13 : Word) : WordReport :=
  let first := a4 prior m10 m11 m12
  let fourth := b3 prior m10 m11
  let third := c3 prior m10
  ⟨forwardFirst prior[1] first.value fourth.value third.value m13 7,
    first.forward + fourth.forward + third.forward + 1,
    first.inverse + fourth.inverse + third.inverse⟩

attribute [local irreducible] c3 b3 a4 d4

theorem c3_result (prior : MD4.State) (m10 : Word) :
    (c3 prior m10).value = MD4B5M10Correction55.localC3 prior[0] prior[1] prior[2] prior[3] m10 := by
  simp only [c3, MD4B5M10Correction55.localC3]

theorem c3_forward (prior : MD4.State) (m10 : Word) : (c3 prior m10).forward = 1 := by
  simp only [c3]

theorem c3_inverse (prior : MD4.State) (m10 : Word) : (c3 prior m10).inverse = 0 := by
  simp only [c3]

theorem b3_result (prior : MD4.State) (m10 m11 : Word) :
    (b3 prior m10 m11).value = MD4B5M10Correction55.localB3 prior[0] prior[1] prior[2] prior[3] m10 m11 := by
  simp only [b3, c3_result, MD4B5M10Correction55.localB3]

theorem b3_forward (prior : MD4.State) (m10 m11 : Word) : (b3 prior m10 m11).forward = 2 := by
  simp only [b3, c3_forward]

theorem b3_inverse (prior : MD4.State) (m10 m11 : Word) : (b3 prior m10 m11).inverse = 0 := by
  simp only [b3, c3_inverse]

theorem a4_result (prior : MD4.State) (m10 m11 m12 : Word) :
    (a4 prior m10 m11 m12).value =
      MD4B5M10Correction55.localA4 prior[0] prior[1] prior[2] prior[3] m10 m11 m12 := by
  simp only [a4, b3_result, c3_result, MD4B5M10Correction55.localA4]

theorem a4_forward (prior : MD4.State) (m10 m11 m12 : Word) : (a4 prior m10 m11 m12).forward = 4 := by
  simp only [a4, b3_forward, c3_forward]

theorem a4_inverse (prior : MD4.State) (m10 m11 m12 : Word) : (a4 prior m10 m11 m12).inverse = 0 := by
  simp only [a4, b3_inverse, c3_inverse, Nat.zero_add]

theorem d4_result (prior : MD4.State) (m10 m11 m12 m13 : Word) :
    (d4 prior m10 m11 m12 m13).value =
      MD4B5M10Correction55.localD4 prior[0] prior[1] prior[2] prior[3] m10 m11 m12 m13 := by
  simp only [d4, a4_result, b3_result, c3_result, MD4B5M10Correction55.localD4]

theorem d4_forward (prior : MD4.State) (m10 m11 m12 m13 : Word) :
    (d4 prior m10 m11 m12 m13).forward = 8 := by
  simp only [d4, a4_forward, b3_forward, c3_forward]

theorem d4_inverse (prior : MD4.State) (m10 m11 m12 m13 : Word) :
    (d4 prior m10 m11 m12 m13).inverse = 0 := by
  simp only [d4, a4_inverse, b3_inverse, c3_inverse, Nat.zero_add]

def readyM10 (block : Block) (mask : Word) : Check :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 10
  let third := c3 prior.value block[10]
  let fourth := b3 prior.value block[10] block[11]
  let first := a4 prior.value block[10] block[11] block[12]
  ⟨decide (third.value &&& mask = 0 ∧ prior.value[1] &&& mask = prior.value[2] &&& mask ∧
      fourth.value &&& mask = mask ∧ first.value &&& mask = mask),
    prior.forward + third.forward + fourth.forward + first.forward,
    prior.inverse + third.inverse + fourth.inverse + first.inverse⟩

attribute [local irreducible] readyM10

theorem ready28_spec (block : Block) :
    (readyM10 block MD4B5M10Bit28Correction55.mask15).value = true ↔
      MD4B5M10Bit28Correction55.m10Guards28 block := by
  simp only [readyM10, MD4FirstRoundWork55.prefix_result, c3_result, b3_result,
    a4_result, decide_eq_true_eq, MD4B5M10Bit28Correction55.m10Guards28]

theorem ready31_spec (block : Block) :
    (readyM10 block MD4B5BitCorrection55.mask18).value = true ↔
      MD4B5M10Correction55.m10Guards block := by
  simp only [readyM10, MD4FirstRoundWork55.prefix_result, c3_result, b3_result,
    a4_result, decide_eq_true_eq, MD4B5M10Correction55.m10Guards]

theorem ready_m10_forward (block : Block) (mask : Word) : (readyM10 block mask).forward = 17 := by
  simp only [readyM10, MD4FirstRoundWork55.prefix_forward, c3_forward, b3_forward, a4_forward]

theorem ready_m10_inverse (block : Block) (mask : Word) : (readyM10 block mask).inverse = 0 := by
  simp only [readyM10, MD4FirstRoundWork55.prefix_inverse, c3_inverse, b3_inverse, a4_inverse, Nat.zero_add]

def readyM11 (block : Block) : Check :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 10
  let fourth := b3 prior.value block[10] block[11]
  let third := c3 prior.value block[10]
  let first := a4 prior.value block[10] block[11] block[12]
  let next := d4 prior.value block[10] block[11] block[12] block[13]
  let mask := MD4B5BitCorrection55.mask16
  ⟨decide (fourth.value &&& mask = 0 ∧ third.value &&& mask = mask ∧ prior.value[1] &&& mask = 0 ∧
      first.value &&& mask = 0 ∧ next.value &&& mask = mask),
    prior.forward + fourth.forward + third.forward + first.forward + next.forward,
    prior.inverse + fourth.inverse + third.inverse + first.inverse + next.inverse⟩

attribute [local irreducible] readyM11

theorem ready29_spec (block : Block) : (readyM11 block).value = true ↔ MD4B5M11Production55.m11Guards block := by
  simp only [readyM11, MD4FirstRoundWork55.prefix_result, b3_result, c3_result,
    a4_result, d4_result, decide_eq_true_eq, MD4B5M11Production55.m11Guards]

theorem ready_m11_forward (block : Block) : (readyM11 block).forward = 25 := by
  simp only [readyM11, MD4FirstRoundWork55.prefix_forward, b3_forward, c3_forward, a4_forward, d4_forward]

theorem ready_m11_inverse (block : Block) : (readyM11 block).inverse = 0 := by
  simp only [readyM11, MD4FirstRoundWork55.prefix_inverse, b3_inverse, c3_inverse,
    a4_inverse, d4_inverse, Nat.zero_add]

def editM10 (block : Block) (delta mask : Word) : MD4StepWork55.Report Block :=
  let changed10 := rewriteWord block ⟨0, by decide⟩ ⟨10, by decide⟩ (block[10] + delta)
  let changed12 := rewriteWord changed10 ⟨0, by decide⟩ ⟨12, by decide⟩ (block[12] - mask)
  MD4StepWork55.pure (rewriteWord changed12 ⟨0, by decide⟩ ⟨14, by decide⟩ (block[14] - mask))

def editM11 (block : Block) : MD4StepWork55.Report Block :=
  let changed11 := rewriteWord block ⟨0, by decide⟩ ⟨11, by decide⟩ (block[11] + ((1 : Word) <<< 29))
  let changed12 := rewriteWord changed11 ⟨0, by decide⟩ ⟨12, by decide⟩ (block[12] - MD4B5BitCorrection55.mask16)
  MD4StepWork55.pure (rewriteWord changed12 ⟨0, by decide⟩ ⟨15, by decide⟩ (block[15] - MD4B5BitCorrection55.mask16))

attribute [local irreducible] editM10 editM11

theorem edit28_result (block : Block) :
    (editM10 block ((1 : Word) <<< 4) MD4B5M10Bit28Correction55.mask15).value =
      MD4B5M10Bit28Correction55.m10Correction28 block := by
  simp only [editM10, MD4StepWork55.pure, MD4B5M10Bit28Correction55.m10Correction28]

theorem edit31_result (block : Block) :
    (editM10 block ((1 : Word) <<< 7) MD4B5BitCorrection55.mask18).value =
      MD4B5M10Correction55.m10Correction block := by
  simp only [editM10, MD4StepWork55.pure, MD4B5M10Correction55.m10Correction]

theorem edit29_result (block : Block) : (editM11 block).value = MD4B5M11Production55.m11Correction block := by
  simp only [editM11, MD4StepWork55.pure, MD4B5M11Production55.m11Correction]

theorem edit_m10_forward (block : Block) (delta mask : Word) : (editM10 block delta mask).forward = 0 := by
  simp only [editM10, MD4StepWork55.pure]

theorem edit_m10_inverse (block : Block) (delta mask : Word) : (editM10 block delta mask).inverse = 0 := by
  simp only [editM10, MD4StepWork55.pure]

theorem edit_m11_forward (block : Block) : (editM11 block).forward = 0 := by
  simp only [editM11, MD4StepWork55.pure]

theorem edit_m11_inverse (block : Block) : (editM11 block).inverse = 0 := by
  simp only [editM11, MD4StepWork55.pure]

end Cryptopals.MD4B5LocalWork55
