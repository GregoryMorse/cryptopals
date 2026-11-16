import Rsa39ByteFoldEquiv

/-!
The source-shaped bounded integer sampler as a cursor over consecutive OS
bytes. The recursion consumes exactly one fixed-width block per attempted
draw and stops at the first accepted masked value. Unlike a preallocated
table, this model exposes the actual variable-length read boundary.
-/

namespace Cryptopals.Rsa39SourceCursor

open Cryptopals.Rsa39ByteFoldEquiv

def sourceWord (bytes : Nat → Fin 256) (cursor width : Nat) : Nat :=
  foldFinBytes (fun coordinate : Fin width => bytes (cursor + coordinate.val))

def sourceValue (bound : Nat) (bytes : Nat → Fin 256)
    (cursor width : Nat) : Nat :=
  sourceWord bytes cursor width % 2^(Nat.size bound)

def sampleLoop (bound width : Nat) (bytes : Nat → Fin 256) :
    Nat → Nat → Option Nat × Nat
  | 0, cursor => (none, cursor)
  | fuel + 1, cursor =>
      let value := sourceValue bound bytes cursor width
      if value < bound then (some value, cursor + width)
      else sampleLoop bound width bytes fuel (cursor + width)

theorem sourceWord_congr (first second : Nat → Fin 256)
    (cursor width : Nat)
    (hPrefix : ∀ index < cursor + width,
      first index = second index) :
    sourceWord first cursor width = sourceWord second cursor width := by
  unfold sourceWord
  congr 1
  funext coordinate
  exact hPrefix _ (by omega)

theorem sourceValue_congr (bound : Nat) (first second : Nat → Fin 256)
    (cursor width : Nat)
    (hPrefix : ∀ index < cursor + width,
      first index = second index) :
    sourceValue bound first cursor width =
      sourceValue bound second cursor width := by
  rw [sourceValue, sourceValue,
    sourceWord_congr first second cursor width hPrefix]

/-- Both the result and the updated byte cursor are determined by no more
than the next `fuel * width` bytes. This is the source loop's non-anticipation
property, independent of its acceptance pattern. -/
theorem sampleLoop_congr (bound width fuel cursor : Nat)
    (first second : Nat → Fin 256)
    (hPrefix : ∀ index < cursor + fuel * width,
      first index = second index) :
    sampleLoop bound width first fuel cursor =
      sampleLoop bound width second fuel cursor := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop]
  | succ fuel ih =>
      have hWord := sourceValue_congr bound first second cursor width
        (by
          intro index hIndex
          apply hPrefix index
          rw [Nat.succ_mul]
          omega)
      simp only [sampleLoop, hWord]
      by_cases h : sourceValue bound second cursor width < bound
      · simp [h]
      · simp only [h, ↓reduceIte]
        apply ih
        intro index hIndex
        apply hPrefix index
        rw [Nat.succ_mul]
        omega

/-- The returned cursor is in the exact interval allowed by the number of
attempts, including the all-rejected case. -/
theorem sampleLoop_cursor_bounds (bound width fuel cursor : Nat)
    (bytes : Nat → Fin 256) :
    cursor ≤ (sampleLoop bound width bytes fuel cursor).2 ∧
      (sampleLoop bound width bytes fuel cursor).2 ≤
        cursor + fuel * width := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop]
  | succ fuel ih =>
      simp only [sampleLoop]
      by_cases h : sourceValue bound bytes cursor width < bound
      · simp only [h, ↓reduceIte]
        rw [Nat.succ_mul]
        omega
      · simp only [h, ↓reduceIte]
        have hTail := ih (cursor + width)
        rw [Nat.succ_mul]
        omega

/-- The exception branch is reached precisely when every allowed raw draw
rejects. The address of draw `attempt` accounts for all earlier reads. -/
theorem sampleLoop_none_iff_all_rejected
    (bound width fuel cursor : Nat) (bytes : Nat → Fin 256) :
    (sampleLoop bound width bytes fuel cursor).1 = none ↔
      ∀ attempt < fuel,
        bound ≤ sourceValue bound bytes
          (cursor + attempt * width) width := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop]
  | succ fuel ih =>
      simp only [sampleLoop]
      by_cases h : sourceValue bound bytes cursor width < bound
      · simp only [h, ↓reduceIte, Option.some_ne_none, false_iff]
        intro hAll
        have hFirst := hAll 0 (by omega)
        have hFirst' : bound ≤ sourceValue bound bytes cursor width := by
          simpa using hFirst
        omega
      · simp only [h, ↓reduceIte]
        rw [ih]
        constructor
        · intro hTail attempt hAttempt
          cases attempt with
          | zero =>
              simpa only [Nat.zero_mul, Nat.add_zero] using
                (Nat.le_of_not_gt h)
          | succ previous =>
              have hPrevious := hTail previous (by omega)
              simpa [Nat.succ_mul, Nat.add_assoc,
                Nat.add_comm, Nat.add_left_comm] using hPrevious
        · intro hAll previous hPrevious
          have hNext := hAll (previous + 1) (by omega)
          simpa [Nat.succ_mul, Nat.add_assoc,
            Nat.add_comm, Nat.add_left_comm] using hNext

theorem sampleLoop_none_consumes_all
    (bound width fuel cursor : Nat) (bytes : Nat → Fin 256)
    (hNone : (sampleLoop bound width bytes fuel cursor).1 = none) :
    (sampleLoop bound width bytes fuel cursor).2 =
      cursor + fuel * width := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop]
  | succ fuel ih =>
      simp only [sampleLoop] at hNone ⊢
      by_cases h : sourceValue bound bytes cursor width < bound
      · simp [h] at hNone
      · simp only [h, ↓reduceIte] at hNone ⊢
        rw [ih (cursor + width) hNone, Nat.succ_mul]
        omega

theorem sampleLoop_some_lt
    (bound width fuel cursor value : Nat) (bytes : Nat → Fin 256)
    (hSome : (sampleLoop bound width bytes fuel cursor).1 =
      some value) : value < bound := by
  induction fuel generalizing cursor with
  | zero => simp [sampleLoop] at hSome
  | succ fuel ih =>
      simp only [sampleLoop] at hSome
      by_cases hAccept : sourceValue bound bytes cursor width < bound
      · simp only [hAccept, ↓reduceIte, Option.some.injEq] at hSome
        subst value
        exact hAccept
      · simp only [hAccept, ↓reduceIte] at hSome
        exact ih (cursor + width) hSome

/-- Strong causality: only bytes actually consumed on the first execution
are needed to reproduce its result and final cursor on another stream. -/
theorem sampleLoop_congr_consumed
    (bound width fuel cursor : Nat) (first second : Nat → Fin 256)
    (hPrefix : ∀ index < (sampleLoop bound width first fuel cursor).2,
      first index = second index) :
    sampleLoop bound width first fuel cursor =
      sampleLoop bound width second fuel cursor := by
  induction fuel generalizing cursor with
  | zero => rfl
  | succ fuel ih =>
      by_cases hAccept : sourceValue bound first cursor width < bound
      · have hEnd : (sampleLoop bound width first (fuel + 1) cursor).2 =
            cursor + width := by simp [sampleLoop, hAccept]
        have hWord : sourceValue bound first cursor width =
            sourceValue bound second cursor width :=
          sourceValue_congr bound first second cursor width
            (by
              intro index hIndex
              apply hPrefix index
              rw [hEnd]
              exact hIndex)
        simp [sampleLoop, hAccept, ← hWord]
      · have hEnd : (sampleLoop bound width first (fuel + 1) cursor).2 =
            (sampleLoop bound width first fuel (cursor + width)).2 := by
          simp [sampleLoop, hAccept]
        have hLower : cursor + width ≤
            (sampleLoop bound width first fuel (cursor + width)).2 :=
          (sampleLoop_cursor_bounds bound width fuel
            (cursor + width) first).1
        have hWord : sourceValue bound first cursor width =
            sourceValue bound second cursor width :=
          sourceValue_congr bound first second cursor width
            (by
              intro index hIndex
              apply hPrefix index
              rw [hEnd]
              omega)
        have hTail := ih (cursor + width) (by
          intro index hIndex
          apply hPrefix index
          rw [hEnd]
          exact hIndex)
        simp [sampleLoop, hAccept, ← hWord, hTail]

end Cryptopals.Rsa39SourceCursor
