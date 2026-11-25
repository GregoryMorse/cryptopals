import PaddingWindowRefine47

set_option autoImplicit false

/-! A symbolic history of accepted residue windows. Updating the history
stores one window rather than enumerating its quotient positions. The replay
theorem identifies its exact candidate set with the existing interval
refinement, but does not supply an efficient singleton readout. -/
namespace Cryptopals.PaddingBulkHistory47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47

structure Window where
  multiplier : Int
  lower : Int
  upper : Int
deriving DecidableEq

def Hits (modulus message : Int) (window : Window) : Prop :=
  window.lower ≤ (message * window.multiplier) % modulus ∧
    (message * window.multiplier) % modulus ≤ window.upper

def Fits (base : List Interval) (windows : List Window)
    (modulus message : Int) : Prop :=
  ContainsAny base message ∧ ∀ window ∈ windows, Hits modulus message window

def Valid (modulus : Int) (window : Window) : Prop :=
  0 < window.multiplier ∧ 0 ≤ window.lower ∧ window.upper < modulus

def replay (base : List Interval) (modulus : Int) :
    List Window → List Interval
  | [] => base
  | window :: rest =>
      windowRefine (replay base modulus rest) window.multiplier modulus
        window.lower window.upper

/-- A symbolic update adds exactly one residue-window constraint. -/
theorem add_exact (base : List Interval) (windows : List Window)
    (modulus message : Int) (window : Window) :
    Fits base (window :: windows) modulus message ↔
      Fits base windows modulus message ∧ Hits modulus message window := by
  simp only [Fits, List.forall_mem_cons]
  constructor
  · rintro ⟨inside, hit, rest⟩
    exact ⟨⟨inside, rest⟩, hit⟩
  · rintro ⟨⟨inside, rest⟩, hit⟩
    exact ⟨inside, hit, rest⟩

/-- Each accepted observation adds one record to the symbolic state. -/
theorem history_length (windows : List Window) (window : Window) :
    (window :: windows).length = windows.length + 1 := by
  simp

/-- Every candidate represented by the iterative quotient enumeration is
represented by exactly the same symbolic conjunction, and conversely. -/
theorem replay_iff (base : List Interval) (modulus message : Int)
    (windows : List Window) (positiveModulus : 0 < modulus)
    (nonnegativeMessage : 0 ≤ message)
    (valid : ∀ window ∈ windows, Valid modulus window) :
    ContainsAny (replay base modulus windows) message ↔
      Fits base windows modulus message := by
  induction windows with
  | nil => simp [replay, Fits]
  | cons window rest inductionHypothesis =>
      have current : Valid modulus window := valid window (by simp)
      have remaining : ∀ item ∈ rest, Valid modulus item := by
        intro item member
        exact valid item (by simp [member])
      simp only [replay]
      rw [windowRefine_residue_iff _ _ _ _ _ _
        current.1 positiveModulus nonnegativeMessage current.2.1 current.2.2]
      rw [inductionHypothesis remaining]
      exact (add_exact base rest modulus message window).symm

end Cryptopals.PaddingBulkHistory47
