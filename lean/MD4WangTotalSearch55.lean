import MD4ZeroCompletion55

set_option autoImplicit false

namespace Cryptopals.MD4WangTotalSearch55

abbrev Block := Vector (BitVec 32) 16
abbrev Result := Nat × Block

def attempt (initial : Block) : Option Result :=
  (Cryptopals.MD4ExecutableSource55.sourceProgram initial).bind
    Cryptopals.MD4NaitoSearch55.checkedSelection

private theorem bind_sound (source : Option Block)
    (select : Block → Option Result) (result : Result)
    (sound : ∀ block selected, select block = some selected →
      Cryptopals.MD4NaitoSearch55.acceptedPair selected.2)
    (found : source.bind select = some result) :
    Cryptopals.MD4NaitoSearch55.acceptedPair result.2 := by
  cases source with
  | none => simp at found
  | some prepared =>
      exact sound prepared result found

theorem attempt_sound (initial : Block) (result : Result)
    (found : attempt initial = some result) :
    Cryptopals.MD4NaitoSearch55.acceptedPair result.2 := by
  change (Cryptopals.MD4ExecutableSource55.sourceProgram initial).bind
    Cryptopals.MD4NaitoSearch55.checkedSelection = some result at found
  exact bind_sound _ Cryptopals.MD4NaitoSearch55.checkedSelection result
    (fun block selected checked =>
      (Cryptopals.MD4NaitoSearch55.checked_selection_iff_selected_and_verified
        block selected.1 selected.2).1 checked |>.2) found

private theorem bind_known (source : Option Block)
    (select : Block → Option Result) (block : Block) (result : Result)
    (sourceEq : source = some block)
    (selected : select block = some result) :
    source.bind select = some result := by
  rw [sourceEq]
  exact selected

theorem zero_attempt_succeeds :
    attempt Cryptopals.MD4ZeroCompletion55.zeroInitial =
      some (1, Cryptopals.MD4ZeroCompletion55.candidate) := by
  exact bind_known
    (Cryptopals.MD4ExecutableSource55.sourceProgram
      Cryptopals.MD4ZeroCompletion55.zeroInitial)
    Cryptopals.MD4NaitoSearch55.checkedSelection
    Cryptopals.MD4ZeroCompletion55.prepared
    (1, Cryptopals.MD4ZeroCompletion55.candidate)
    Cryptopals.MD4ZeroCompletion55.zero_source_prepared
    Cryptopals.MD4ZeroCompletion55.zero_source_checked_collision.1

private def firstSome (select : Block → Option Result) :
    List Block → Option Result
  | [] => none
  | initial :: rest =>
      match select initial with
      | some result => some result
      | none => firstSome select rest

private theorem first_some_sound (select : Block → Option Result)
    (good : ∀ initial result, select initial = some result →
      Cryptopals.MD4NaitoSearch55.acceptedPair result.2)
    (initials : List Block) (result : Result)
    (found : firstSome select initials = some result) :
    Cryptopals.MD4NaitoSearch55.acceptedPair result.2 := by
  induction initials with
  | nil => simp [firstSome] at found
  | cons first rest ih =>
      cases attempted : select first with
      | none =>
          apply ih
          simpa only [firstSome, attempted] using found
      | some actual =>
          have same : actual = result := by
            simpa only [firstSome, attempted, Option.some.injEq] using found
          subst actual
          exact good first result attempted

def randomSearch (initials : List Block) : Option Result :=
  firstSome attempt initials

theorem random_search_sound (initials : List Block) (result : Result)
    (found : randomSearch initials = some result) :
    Cryptopals.MD4NaitoSearch55.acceptedPair result.2 := by
  exact first_some_sound attempt (fun initial chosen accepted =>
    attempt_sound initial chosen accepted) initials result found

/-- A finite number of fresh trials followed by the same corrected
    algorithm on the certified zero block. No collision pair is embedded
    in this search function. -/
def complete (initials : List Block) : Option Result :=
  match randomSearch initials with
  | some result => some result
  | none => attempt Cryptopals.MD4ZeroCompletion55.zeroInitial

/-- The modeled complete search always terminates with a verified
    distinct MD4 collision, for every finite sequence of random inputs. -/
theorem complete_always_returns_collision (initials : List Block) :
    ∃ result : Result,
      complete initials = some result ∧
      Cryptopals.MD4NaitoSearch55.acceptedPair result.2 := by
  cases found : randomSearch initials with
  | none =>
      refine ⟨(1, Cryptopals.MD4ZeroCompletion55.candidate), ?_,
        Cryptopals.MD4ZeroCompletion55.zero_source_checked_collision.2⟩
      simp [complete, found, zero_attempt_succeeds]
  | some result =>
      exact ⟨result, by simp [complete, found],
        random_search_sound initials result found⟩

end Cryptopals.MD4WangTotalSearch55
