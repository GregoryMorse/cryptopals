import FinitePrefixCodeCount
import UniformBelowStoppedWindow

set_option autoImplicit false

/-! The consumed words of a deterministic prefix rule form a prefix-free
family of reached transcripts. The transcript determines the state and
therefore the shape of any subsequent observation. -/
namespace Cryptopals.FinitePrefixTranscripts

open FiniteStoppedWindow FinitePrefixBudget FinitePrefixCodeCount
open scoped BigOperators

variable {α State : Type*} {total : Nat}

private theorem start_fits (rule : Rule α total State) (state : State) : rule.start state ≤ total :=
  (Nat.le_add_right _ _).trans (rule.fits state)

private def headAt (rule : Rule α total State) (state : State)
    (sample : Words α total) : Words α (rule.start state) :=
  fun coordinate => sample (Fin.castLE (start_fits rule state) coordinate)

abbrev Transcript (rule : Rule α total State) := Σ state : State, Words α (rule.start state)

def transcript (rule : Rule α total State) (sample : Words α total) : Transcript rule :=
  ⟨rule.read sample, headAt rule (rule.read sample) sample⟩

abbrev Reached (rule : Rule α total State) :=
  {entry : Transcript rule // ∃ sample, transcript rule sample = entry}

noncomputable instance [Finite α] (rule : Rule α total State) : Fintype (Reached rule) := by
  let visit (sample : Words α total) : Reached rule :=
    ⟨transcript rule sample, sample, rfl⟩
  have onto : Function.Surjective visit := by
    rintro ⟨entry, ⟨sample, rfl⟩⟩
    exact ⟨sample, rfl⟩
  let : Finite (Reached rule) := Finite.of_surjective visit onto
  exact Fintype.ofFinite _

theorem transcript_eq_of_agrees (rule : Rule α total State) (before after : Words α total)
    (agrees : ∀ i : Fin total, i.val < rule.start (rule.read before) → after i = before i) :
    transcript rule after = transcript rule before := by
  have state := rule.determined before after agrees
  unfold transcript
  rw [state]
  apply congrArg (Sigma.mk (rule.read before))
  funext coordinate
  exact agrees (Fin.castLE (start_fits rule (rule.read before)) coordinate) coordinate.isLt

theorem matches_iff_transcript (rule : Rule α total State) (entry : Reached rule) (sample : Words α total) :
    HeadMatches entry.val.2 (start_fits rule entry.val.1) sample ↔ transcript rule sample = entry.val := by
  obtain ⟨entry, reference, rfl⟩ := entry
  constructor
  · intro matched
    apply transcript_eq_of_agrees
    intro coordinate before
    simpa only [transcript, headAt, Fin.castLE] using matched ⟨coordinate.val, before⟩
  · intro equal
    have same : transcript rule sample = transcript rule reference := equal
    change HeadMatches (transcript rule reference).2 (start_fits rule (transcript rule reference).1) sample
    rw [← same]
    intro _
    rfl

private theorem transcripts_separate (rule : Rule α total State) (before after : Words α total)
    (different : transcript rule before ≠ transcript rule after) :
    ∃ coordinate : Fin (min (rule.start (rule.read before)) (rule.start (rule.read after))),
      headAt rule (rule.read before) before (Fin.castLE (min_le_left _ _) coordinate) ≠
        headAt rule (rule.read after) after (Fin.castLE (min_le_right _ _) coordinate) := by
  by_contra noSeparation
  have agrees (position : Fin total)
      (earlier : position.val < min (rule.start (rule.read before)) (rule.start (rule.read after))) :
      after position = before position := by
    by_contra differentLetter
    exact noSeparation ⟨⟨position.val, earlier⟩, by
      simpa only [headAt, Fin.castLE] using Ne.symm differentLetter⟩
  apply different
  by_cases shorter : rule.start (rule.read before) ≤ rule.start (rule.read after)
  · exact (transcript_eq_of_agrees rule before after fun position within =>
      agrees position (by rwa [min_eq_left shorter])).symm
  · exact transcript_eq_of_agrees rule after before fun position within =>
      (agrees position (by rwa [min_eq_right (Nat.le_of_not_ge shorter)])).symm

def transcriptCode (rule : Rule α total State) : PrefixCode α (Reached rule) where
  length entry := rule.start entry.val.1
  head entry := entry.val.2
  separates first second different := by
    obtain ⟨_, left, rfl⟩ := first
    obtain ⟨_, right, rfl⟩ := second
    exact transcripts_separate rule left right fun equal => different (Subtype.ext equal)

theorem transcript_event_count [Finite α] [Nonempty α] (rule : Rule α total State)
    (event : (state : State) → Words α (rule.width state) → Prop) :
    count (rule.event event) =
      ∑ entry : Reached rule, Nat.card α ^ (total - (rule.start entry.val.1 + rule.width entry.val.1)) *
        count (event entry.val.1) := by
  let code := transcriptCode rule
  let widths (entry : Reached rule) := rule.width entry.val.1
  have fits (entry : Reached rule) : code.length entry + widths entry ≤ total := rule.fits entry.val.1
  have counted := code_event_count code widths fits (fun entry => event entry.val.1)
  let selected (sample : Words α total) := ∃ entry : Reached rule,
    HeadMatches entry.val.2 (start_fits rule entry.val.1) sample ∧
      event entry.val.1 (rule.block entry.val.1 sample)
  change count selected = _ at counted
  have same : count (rule.event event) = count selected := by
    apply Nat.card_congr
    apply Equiv.subtypeEquivRight
    intro sample
    let reached : Reached rule := ⟨transcript rule sample, sample, rfl⟩
    constructor
    · intro accepted
      exact ⟨reached, (matches_iff_transcript rule reached sample).mpr rfl, accepted⟩
    · rintro ⟨entry, matched, accepted⟩
      have equal : entry = reached :=
        Subtype.ext ((matches_iff_transcript rule entry sample).mp matched).symm
      subst entry
      exact accepted
  exact same.trans counted

open UniformBelowSource (Sample capped_words_le)
open UniformBelowStoppedWindow (sampleWords sample_words_prefix_determines)

def cappedRule (encode : α → Nat) (bound attempts : Nat) (widths : Sample → Nat)
    (available : ∀ result : Sample, result.used ≤ attempts → result.used + widths result ≤ total) :
    Rule α total {result : Sample // result.used ≤ attempts} where
  read words := ⟨sampleWords encode bound attempts words, capped_words_le bound attempts _⟩
  start result := result.val.used
  width result := widths result.val
  fits result := available result.val result.property
  determined before after agrees :=
    Subtype.ext (sample_words_prefix_determines encode bound attempts before after agrees)

theorem capped_event_count [Finite α] [Nonempty α] (encode : α → Nat) (bound attempts : Nat)
    (widths : Sample → Nat)
    (available : ∀ result : Sample, result.used ≤ attempts → result.used + widths result ≤ total)
    (event : (result : Sample) → Words α (widths result) → Prop) :
    count (fun words : Words α total =>
      let result := sampleWords encode bound attempts words
      event result (window words result.used (available result (capped_words_le bound attempts _)))) =
      ∑ entry : Reached (cappedRule encode bound attempts widths available),
        let result := entry.val.1.val
        Nat.card α ^ (total - (result.used + widths result)) * count (event result) :=
  transcript_event_count (cappedRule encode bound attempts widths available) (fun result => event result.val)

end Cryptopals.FinitePrefixTranscripts
