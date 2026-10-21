import P256CarryFault
import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! The four little-endian 64-bit register operations in the original
`p256SubInternal` listing. This is the arithmetic layer between the paper's
Plan 9 instructions and `P256CarryFault.buggySub`; point-formula propagation
and the five-bit adaptive attack are separate obligations. -/
namespace Cryptopals.P256CarryLimb

def radix : Nat := 2 ^ 64

structure Words where
  w0 : Nat
  w1 : Nat
  w2 : Nat
  w3 : Nat

def pack (words : Words) : Nat :=
  words.w0 + radix * words.w1 + radix ^ 2 * words.w2 +
    radix ^ 3 * words.w3

def unpack (value : Nat) : Words :=
  let q1 := value / radix
  let q2 := q1 / radix
  let q3 := q2 / radix
  ⟨value % radix, q1 % radix, q2 % radix, q3 % radix⟩

theorem unpack_bounded (value : Nat) :
    (unpack value).w0 < radix ∧ (unpack value).w1 < radix ∧
      (unpack value).w2 < radix ∧ (unpack value).w3 < radix := by
  unfold unpack
  exact ⟨Nat.mod_lt _ (by decide), Nat.mod_lt _ (by decide),
    Nat.mod_lt _ (by decide), Nat.mod_lt _ (by decide)⟩

theorem pack_unpack (value : Nat) (valueBound : value < radix ^ 4) :
    pack (unpack value) = value := by
  let q1 := value / radix
  let q2 := q1 / radix
  let q3 := q2 / radix
  have h0 := Nat.mod_add_div value radix
  have h1 := Nat.mod_add_div q1 radix
  have h2 := Nat.mod_add_div q2 radix
  have h3 := Nat.mod_add_div q3 radix
  have q4 : q3 / radix = 0 := by
    have quotient : q3 / radix = value / radix ^ 4 := by
      dsimp [q3, q2, q1]
      simp only [Nat.div_div_eq_div_mul]
      congr 1
    rw [quotient]
    exact Nat.div_eq_zero_iff.mpr (Or.inr valueBound)
  change value % radix + radix * (q1 % radix) +
      radix ^ 2 * (q2 % radix) + radix ^ 3 * (q3 % radix) = value
  rw [q4] at h3
  simp only [mul_zero, add_zero] at h3
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 +
    radix ^ 3 * h3

/-- `SUBQ`/`SBBQ`: the second projection is the outgoing borrow bit. -/
def subStep (left right incoming : Nat) : Nat × Nat :=
  if left < right + incoming then
    (left + radix - (right + incoming), 1)
  else (left - (right + incoming), 0)

theorem subStep_identity (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix)
    (incomingBound : incoming ≤ 1) :
    let result := subStep left right incoming
    result.1 + right + incoming = left + radix * result.2 ∧
      result.1 < radix ∧ result.2 ≤ 1 := by
  dsimp [subStep]
  split_ifs <;> omega

/-- `ADDQ`/`ADCQ`: the second projection is the outgoing carry bit. -/
def addStep (left right incoming : Nat) : Nat × Nat :=
  let total := left + right + incoming
  (total % radix, total / radix)

theorem addStep_identity (left right incoming : Nat)
    (leftBound : left < radix) (rightBound : right < radix)
    (incomingBound : incoming ≤ 1) :
    let result := addStep left right incoming
    result.1 + radix * result.2 = left + right + incoming ∧
      result.1 < radix ∧ result.2 ≤ 1 := by
  dsimp [addStep]
  have division := Nat.mod_add_div (left + right + incoming) radix
  have remainder := Nat.mod_lt (left + right + incoming) (by decide : 0 < radix)
  have totalBound : left + right + incoming < 2 * radix := by omega
  have quotientBound : (left + right + incoming) / radix < 2 :=
    (Nat.div_lt_iff_lt_mul (by decide : 0 < radix)).2 totalBound
  constructor
  · simpa [Nat.mul_comm] using division
  constructor
  · exact remainder
  · omega

/-- Telescoping the four per-register borrow identities reconstructs the
entire 256-bit wrapped subtraction, including its final borrow flag. -/
theorem four_substeps_reassemble (left right difference : Words)
    (carry1 carry2 carry3 finalBorrow : Nat)
    (h0 : difference.w0 + right.w0 = left.w0 + radix * carry1)
    (h1 : difference.w1 + right.w1 + carry1 =
      left.w1 + radix * carry2)
    (h2 : difference.w2 + right.w2 + carry2 =
      left.w2 + radix * carry3)
    (h3 : difference.w3 + right.w3 + carry3 =
      left.w3 + radix * finalBorrow) :
    pack difference + pack right =
      pack left + radix ^ 4 * finalBorrow := by
  unfold pack
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3

/-- The correction `ADDQ -1; ADCQ p1; ADCQ 0; ADCQ p3` reconstructs
`difference + p` modulo 2^256 and records the high carry. -/
theorem four_addsteps_reassemble (difference modulus corrected : Words)
    (carry1 carry2 carry3 finalCarry : Nat)
    (h0 : corrected.w0 + radix * carry1 =
      difference.w0 + modulus.w0)
    (h1 : corrected.w1 + radix * carry2 =
      difference.w1 + modulus.w1 + carry1)
    (h2 : corrected.w2 + radix * carry3 =
      difference.w2 + modulus.w2 + carry2)
    (h3 : corrected.w3 + radix * finalCarry =
      difference.w3 + modulus.w3 + carry3) :
    pack corrected + radix ^ 4 * finalCarry =
      pack difference + pack modulus := by
  unfold pack
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3

def bounded (words : Words) : Prop :=
  words.w0 < radix ∧ words.w1 < radix ∧
    words.w2 < radix ∧ words.w3 < radix

def subChain (left right : Words) : Words × Nat :=
  let s0 := subStep left.w0 right.w0 0
  let s1 := subStep left.w1 right.w1 s0.2
  let s2 := subStep left.w2 right.w2 s1.2
  let s3 := subStep left.w3 right.w3 s2.2
  (⟨s0.1, s1.1, s2.1, s3.1⟩, s3.2)

theorem subChain_correct (left right : Words)
    (leftBound : bounded left) (rightBound : bounded right) :
    pack (subChain left right).1 + pack right =
        pack left + radix ^ 4 * (subChain left right).2 ∧
      bounded (subChain left right).1 ∧
      (subChain left right).2 ≤ 1 := by
  let s0 := subStep left.w0 right.w0 0
  let s1 := subStep left.w1 right.w1 s0.2
  let s2 := subStep left.w2 right.w2 s1.2
  let s3 := subStep left.w3 right.w3 s2.2
  obtain ⟨hl0, hl1, hl2, hl3⟩ := leftBound
  obtain ⟨hr0, hr1, hr2, hr3⟩ := rightBound
  have h0 := subStep_identity left.w0 right.w0 0 hl0 hr0 (by decide)
  have h1 := subStep_identity left.w1 right.w1 s0.2 hl1 hr1 h0.2.2
  have h2 := subStep_identity left.w2 right.w2 s1.2 hl2 hr2 h1.2.2
  have h3 := subStep_identity left.w3 right.w3 s2.2 hl3 hr3 h2.2.2
  change pack ⟨s0.1, s1.1, s2.1, s3.1⟩ + pack right =
        pack left + radix ^ 4 * s3.2 ∧
      bounded ⟨s0.1, s1.1, s2.1, s3.1⟩ ∧ s3.2 ≤ 1
  refine ⟨four_substeps_reassemble left right
    ⟨s0.1, s1.1, s2.1, s3.1⟩ s0.2 s1.2 s2.2 s3.2
    h0.1 h1.1 h2.1 h3.1, ?_, h3.2.2⟩
  exact ⟨h0.2.1, h1.2.1, h2.2.1, h3.2.1⟩

def addChain (left right : Words) : Words × Nat :=
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  (⟨s0.1, s1.1, s2.1, s3.1⟩, s3.2)

theorem addChain_correct (left right : Words)
    (leftBound : bounded left) (rightBound : bounded right) :
    pack (addChain left right).1 +
        radix ^ 4 * (addChain left right).2 = pack left + pack right ∧
      bounded (addChain left right).1 ∧
      (addChain left right).2 ≤ 1 := by
  let s0 := addStep left.w0 right.w0 0
  let s1 := addStep left.w1 right.w1 s0.2
  let s2 := addStep left.w2 right.w2 s1.2
  let s3 := addStep left.w3 right.w3 s2.2
  obtain ⟨hl0, hl1, hl2, hl3⟩ := leftBound
  obtain ⟨hr0, hr1, hr2, hr3⟩ := rightBound
  have h0 := addStep_identity left.w0 right.w0 0 hl0 hr0 (by decide)
  have h1 := addStep_identity left.w1 right.w1 s0.2 hl1 hr1 h0.2.2
  have h2 := addStep_identity left.w2 right.w2 s1.2 hl2 hr2 h1.2.2
  have h3 := addStep_identity left.w3 right.w3 s2.2 hl3 hr3 h2.2.2
  change pack ⟨s0.1, s1.1, s2.1, s3.1⟩ + radix ^ 4 * s3.2 =
        pack left + pack right ∧
      bounded ⟨s0.1, s1.1, s2.1, s3.1⟩ ∧ s3.2 ≤ 1
  refine ⟨four_addsteps_reassemble left right
    ⟨s0.1, s1.1, s2.1, s3.1⟩ s0.2 s1.2 s2.2 s3.2
    h0.1 h1.1 h2.1 h3.1, ?_, h3.2.2⟩
  exact ⟨h0.2.1, h1.2.1, h2.2.1, h3.2.1⟩

def primeWords : Words :=
  ⟨radix - 1, 2 ^ 32 - 1, 0, radix - 2 ^ 32 + 1⟩

theorem primeWords_pack : pack primeWords = P256CarryFault.prime := by
  decide

theorem primeWords_bounded : bounded primeWords := by
  unfold bounded primeWords radix
  norm_num

theorem radix_four : radix ^ 4 = P256CarryFault.limbModulus := by
  decide

theorem pack_lt_radix_four (words : Words) (bound : bounded words) :
    pack words < radix ^ 4 := by
  obtain ⟨h0, h1, h2, h3⟩ := bound
  unfold pack radix at *
  omega

/-- The four `SUBQ`/`SBBQ` words give the wrapped difference and the
correct final borrow for any two canonical 256-bit operands. -/
theorem subChain_numeric (a b : Nat)
    (ha : a < radix ^ 4) (hb : b < radix ^ 4) :
    let result := subChain (unpack a) (unpack b)
    pack result.1 + b = a + radix ^ 4 * result.2 ∧
      result.2 = if a < b then 1 else 0 := by
  let result := subChain (unpack a) (unpack b)
  have chain := subChain_correct (unpack a) (unpack b)
    (unpack_bounded a) (unpack_bounded b)
  have leftPack := pack_unpack a ha
  have rightPack := pack_unpack b hb
  have diffBound := pack_lt_radix_four result.1 chain.2.1
  have borrowBound : result.2 ≤ 1 := chain.2.2
  have equation : pack result.1 + b = a + radix ^ 4 * result.2 := by
    simpa only [result, leftPack, rightPack] using chain.1
  constructor
  · exact equation
  · change result.2 = if a < b then 1 else 0
    have positiveRadix : 0 < radix ^ 4 := by decide
    unfold radix at equation diffBound positiveRadix
    norm_num at equation diffBound positiveRadix
    by_cases less : a < b
    · have borrowOne : result.2 = 1 := by omega
      simpa [less] using borrowOne
    · have borrowZero : result.2 = 0 := by omega
      simpa [less] using borrowZero

/-- The four `ADDQ`/`ADCQ` words reconstruct the corrected result and the
carry that the historical `ADCQ $0, mul0` accidentally observes. -/
theorem addChain_numeric (difference : Nat)
    (differenceBound : difference < radix ^ 4) :
    let result := addChain (unpack difference) primeWords
    pack result.1 + radix ^ 4 * result.2 =
        difference + P256CarryFault.prime ∧
      result.2 =
        if radix ^ 4 ≤ difference + P256CarryFault.prime then 1 else 0 := by
  let result := addChain (unpack difference) primeWords
  have chain := addChain_correct (unpack difference) primeWords
    (unpack_bounded difference) primeWords_bounded
  have diffPack := pack_unpack difference differenceBound
  have correctedBound := pack_lt_radix_four result.1 chain.2.1
  have carryBound : result.2 ≤ 1 := chain.2.2
  have equation : pack result.1 + radix ^ 4 * result.2 =
      difference + P256CarryFault.prime := by
    simpa only [result, diffPack, primeWords_pack] using chain.1
  constructor
  · exact equation
  · change result.2 =
        if radix ^ 4 ≤ difference + P256CarryFault.prime then 1 else 0
    unfold radix at equation correctedBound ⊢
    unfold P256CarryFault.prime at equation ⊢
    norm_num at equation correctedBound ⊢
    split_ifs with carry <;> omega

/-- `SBBQ $0, mul0; ADCQ $0, mul0; CMOVQNE`: the final register is
zero exactly when the unrelated correction carry equals the borrow bit. -/
def selector (borrow carry : Nat) : Nat :=
  ((if borrow = 1 then radix - 1 else 0) + carry) % radix

theorem selector_zero_iff (borrow carry : Nat)
    (borrowBit : borrow ≤ 1) (carryBit : carry ≤ 1) :
    selector borrow carry = 0 ↔ borrow = carry := by
  have borrowCases : borrow = 0 ∨ borrow = 1 := by omega
  have carryCases : carry = 0 ∨ carry = 1 := by omega
  rcases borrowCases with h0 | h1 <;>
    rcases carryCases with c0 | c1 <;>
    subst borrow <;> subst carry <;> norm_num [selector, radix]

def limbOutput (a b : Nat) : Nat :=
  let subtraction := subChain (unpack a) (unpack b)
  let correction := addChain subtraction.1 primeWords
  if selector subtraction.2 correction.2 = 0 then
    pack correction.1 else pack subtraction.1

/-- Exact arithmetic effect of the paper's original four-register instruction
chain, including the unrelated carry entering the conditional move. -/
theorem limbOutput_eq_buggySub (a b : Nat)
    (ha : a < P256CarryFault.prime)
    (hb : b < P256CarryFault.prime) :
    limbOutput a b = P256CarryFault.buggySub a b := by
  let subtraction := subChain (unpack a) (unpack b)
  let correction := addChain subtraction.1 primeWords
  have aBound : a < radix ^ 4 :=
    ha.trans (by rw [radix_four]; exact P256CarryFault.prime_lt_limb)
  have bBound : b < radix ^ 4 :=
    hb.trans (by rw [radix_four]; exact P256CarryFault.prime_lt_limb)
  have subCertificate := subChain_correct (unpack a) (unpack b)
    (unpack_bounded a) (unpack_bounded b)
  have subEquation : pack subtraction.1 + b =
      a + radix ^ 4 * subtraction.2 :=
    (subChain_numeric a b aBound bBound).1
  have borrow : subtraction.2 = if a < b then 1 else 0 :=
    (subChain_numeric a b aBound bBound).2
  have diffBound := pack_lt_radix_four subtraction.1 subCertificate.2.1
  have addCertificate := addChain_correct subtraction.1 primeWords
    subCertificate.2.1 primeWords_bounded
  have addEquation : pack correction.1 + radix ^ 4 * correction.2 =
      pack subtraction.1 + P256CarryFault.prime := by
    simpa only [correction, primeWords_pack] using addCertificate.1
  have correctedBound := pack_lt_radix_four correction.1 addCertificate.2.1
  have carryBit : correction.2 ≤ 1 := addCertificate.2.2
  have borrowBit : subtraction.2 ≤ 1 := subCertificate.2.2
  have selected : selector subtraction.2 correction.2 = 0 ↔
      subtraction.2 = correction.2 :=
    selector_zero_iff subtraction.2 correction.2 borrowBit carryBit
  have primeGap : P256CarryFault.prime + P256CarryFault.gap =
      radix ^ 4 := by
    rw [radix_four]
    exact P256CarryFault.prime_add_gap
  change (if selector subtraction.2 correction.2 = 0 then
      pack correction.1 else pack subtraction.1) =
        P256CarryFault.buggySub a b
  by_cases less : a < b
  · have borrowOne : subtraction.2 = 1 := by simpa [less] using borrow
    have carryOne : correction.2 = 1 := by
      rw [borrowOne] at subEquation
      unfold radix at subEquation addEquation diffBound correctedBound primeGap
      norm_num at subEquation addEquation diffBound correctedBound primeGap
      omega
    have selectorZero : selector subtraction.2 correction.2 = 0 :=
      selected.mpr (borrowOne.trans carryOne.symm)
    simp only [selectorZero, ↓reduceIte]
    simp [P256CarryFault.buggySub, show ¬b ≤ a by omega]
    rw [borrowOne] at subEquation
    rw [carryOne] at addEquation
    unfold radix at subEquation addEquation
    norm_num at subEquation addEquation
    omega
  · have borrowZero : subtraction.2 = 0 := by simpa [less] using borrow
    by_cases small : a - b < P256CarryFault.gap
    · have carryZero : correction.2 = 0 := by
        rw [borrowZero] at subEquation
        unfold radix at subEquation addEquation diffBound correctedBound primeGap
        norm_num at subEquation addEquation diffBound correctedBound primeGap
        omega
      have selectorZero : selector subtraction.2 correction.2 = 0 :=
        selected.mpr (borrowZero.trans carryZero.symm)
      simp only [selectorZero, ↓reduceIte]
      simp [P256CarryFault.buggySub, show b ≤ a by omega, small]
      rw [borrowZero] at subEquation
      rw [carryZero] at addEquation
      unfold radix at subEquation addEquation
      norm_num at subEquation addEquation
      omega
    · have carryOne : correction.2 = 1 := by
        rw [borrowZero] at subEquation
        unfold radix at subEquation addEquation diffBound correctedBound primeGap
        norm_num at subEquation addEquation diffBound correctedBound primeGap
        omega
      have selectorNonzero : selector subtraction.2 correction.2 ≠ 0 := by
        intro zero
        exact (by omega : subtraction.2 ≠ correction.2) (selected.mp zero)
      simp only [selectorNonzero, ↓reduceIte]
      simp [P256CarryFault.buggySub, show b ≤ a by omega, small]
      rw [borrowZero] at subEquation
      omega

end Cryptopals.P256CarryLimb
