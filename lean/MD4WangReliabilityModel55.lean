import MD4WangExecutableSuccess55
import MD4Probability55

set_option autoImplicit false

namespace Cryptopals.MD4WangReliabilityModel55

abbrev Block := Vector (BitVec 32) 16

/-- The two early third-round sign bits on the actual source's prepared
    block. Keeping the prepared block explicit avoids normalizing the full
    correction program when reasoning about these two observations. -/
def earlyBits (prepared : Block) : Bool × Bool :=
  ((Cryptopals.MD4Path55.stepWord prepared 35).getLsbD 31,
   (Cryptopals.MD4Path55.stepWord prepared 36).getLsbD 31)

/-- If both actual source sign bits are one, the checked production-model
    selector returns the unmodified prepared block at index zero. -/
theorem early_bits_11_give_checked_collision (initial prepared : Block)
    (run : Cryptopals.MD4ExecutableSource55.sourceProgram initial =
      some prepared)
    (signs : earlyBits prepared = (true, true)) :
    Cryptopals.MD4NaitoSearch55.checkedSelection prepared =
      some (0, prepared) ∧
    Cryptopals.MD4NaitoSearch55.acceptedPair prepared := by
  have tail : Cryptopals.MD4NaitoSearch55.tailAccepted prepared = true := by
    unfold earlyBits at signs
    have first : (Cryptopals.MD4Path55.stepWord prepared 35).getLsbD 31 =
        true := by simpa only using congrArg Prod.fst signs
    have second : (Cryptopals.MD4Path55.stepWord prepared 36).getLsbD 31 =
        true := by simpa only using congrArg Prod.snd signs
    change (Cryptopals.MD4Path55.stepWord prepared 35).getLsbD 31 &&
      (Cryptopals.MD4Path55.stepWord prepared 36).getLsbD 31 = true
    simp only [first, second, Bool.true_and]
    decide
  have selected : Cryptopals.MD4NaitoSearch55.selectCandidate prepared =
      some (0, prepared) := by
    simp [Cryptopals.MD4NaitoSearch55.selectCandidate, tail]
  have checked := Cryptopals.MD4WangExecutableSuccess55.source_program_checked_eq_selected
    initial prepared run
  have valid := Cryptopals.MD4WangExecutableSuccess55.source_program_selected_is_collision
    initial prepared 0 prepared run selected
  exact ⟨checked.trans selected, valid⟩

/-- Outcome counts for an explicitly chosen population of prepared blocks.
    Duplicates retain their multiplicity when initial seeds map to one block. -/
def outcomeCount (prepared : List Block) (bits : Bool × Bool) : Nat :=
  (prepared.filter fun block => earlyBits block == bits).length

theorem outcome_counts_partition (initials : List Block) :
    outcomeCount initials (false, false) +
      outcomeCount initials (false, true) +
      outcomeCount initials (true, false) +
      outcomeCount initials (true, true) = initials.length := by
  induction initials with
  | nil => rfl
  | cons first rest ih =>
      cases value : earlyBits first with
      | mk a b =>
          cases a <;> cases b <;>
            simp [outcomeCount, value] at ih ⊢ <;> omega

/-- Uniformity of four sign outcomes implies one early success in four
    uniformly sampled prepared blocks. Uniformity itself is a premise. -/
theorem uniform_early_bits_give_quarter (initials : List Block)
    (h00 : outcomeCount initials (false, false) =
      outcomeCount initials (true, true))
    (h01 : outcomeCount initials (false, true) =
      outcomeCount initials (true, true))
    (h10 : outcomeCount initials (true, false) =
      outcomeCount initials (true, true)) :
    4 * outcomeCount initials (true, true) = initials.length := by
  have partition := outcome_counts_partition initials
  omega

/-- The population induced by running the exact corrected source on each
    initial block. Repeated outputs are kept, preserving the seed measure. -/
def preparedPopulation (initials : List Block) : List Block :=
  initials.filterMap Cryptopals.MD4ExecutableSource55.sourceProgram

def sourceEarlySuccess (initial : Block) : Bool :=
  ((Cryptopals.MD4ExecutableSource55.sourceProgram initial).map fun prepared =>
    earlyBits prepared == (true, true)).getD false

theorem prepared_population_length (initials : List Block) :
    (preparedPopulation initials).length = initials.length := by
  induction initials with
  | nil => rfl
  | cons first rest ih =>
      obtain ⟨prepared, run, _, _⟩ :=
        Cryptopals.MD4ExecutableSource55.source_program_succeeds_with_path_and_shields
          first
      simp [preparedPopulation, run] at ih ⊢
      exact ih

private theorem filter_map_filter_length {α β : Type}
    (inputs : List α) (program : α → Option β) (accepted : β → Bool) :
    (inputs.filter fun input => ((program input).map accepted).getD false).length =
      ((inputs.filterMap program).filter accepted).length := by
  induction inputs with
  | nil => rfl
  | cons first rest ih =>
      cases run : program first with
      | none => simp [run, ih]
      | some output =>
          cases pass : accepted output <;> simp [run, pass, ih]

theorem source_early_success_count (initials : List Block) :
    (initials.filter sourceEarlySuccess).length =
      outcomeCount (preparedPopulation initials) (true, true) := by
  exact filter_map_filter_length initials
    Cryptopals.MD4ExecutableSource55.sourceProgram
    (fun prepared => earlyBits prepared == (true, true))

/-- A uniform four-outcome premise on the actual executable source's
    prepared outputs yields exactly one early collision per four uniformly
    sampled inputs. It does not assert or derive that premise. -/
theorem uniform_source_gives_quarter (initials : List Block)
    (h00 : outcomeCount (preparedPopulation initials) (false, false) =
      outcomeCount (preparedPopulation initials) (true, true))
    (h01 : outcomeCount (preparedPopulation initials) (false, true) =
      outcomeCount (preparedPopulation initials) (true, true))
    (h10 : outcomeCount (preparedPopulation initials) (true, false) =
      outcomeCount (preparedPopulation initials) (true, true)) :
    4 * (initials.filter sourceEarlySuccess).length = initials.length := by
  rw [source_early_success_count, ← prepared_population_length initials]
  exact uniform_early_bits_give_quarter (preparedPopulation initials)
    h00 h01 h10

end Cryptopals.MD4WangReliabilityModel55
