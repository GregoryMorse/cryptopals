import RC4ReferenceHostSelector
import RC4AffinityJoint

/-! The Python/C# runner-up gap is exactly the strict host certificate
    used by the probabilistic recovery theorem. -/
namespace Cryptopals.RC4ReferenceHostMargin

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def firstRival (selected : Byte) : Byte :=
  if selected = 0 then 1 else 0

theorem first_rival_ne (selected : Byte) :
    firstRival selected ≠ selected := by
  by_cases h : selected = 0
  · simp [firstRival, h]
  · simpa [firstRival, h] using (Ne.symm h)

def rivalList (selected : Byte) : List Byte :=
  (List.finRange 256).filter (· ≠ selected)

def runnerUpScore (counts referenceCount : Histogram)
    (selected : Byte) : Int :=
  let score := RC4ReferenceHostSelector.score counts referenceCount
  (rivalList selected).foldl
    (fun current rival => max current (score rival))
    (score (firstRival selected))

private theorem fold_current_le
    (score : Byte → Int) (values : List Byte) (current : Int) :
    current ≤ values.foldl
      (fun previous rival => max previous (score rival)) current := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      simpa only [List.foldl_cons] using
        (le_max_left current (score next)).trans
          (ih (max current (score next)))

private theorem fold_member_le
    (score : Byte → Int) (values : List Byte) (current : Int)
    (rival : Byte) (member : rival ∈ values) :
    score rival ≤ values.foldl
      (fun previous value => max previous (score value)) current := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      rcases List.mem_cons.mp member with rfl | hrest
      · simpa only [List.foldl_cons] using
          (le_max_right current (score rival)).trans
            (fold_current_le score rest (max current (score rival)))
      · simpa only [List.foldl_cons] using
          ih (max current (score next)) hrest

private theorem fold_lt_bound
    (score : Byte → Int) (values : List Byte)
    (current bound : Int)
    (current_lt : current < bound)
    (all_lt : ∀ rival ∈ values, score rival < bound) :
    values.foldl (fun previous rival => max previous (score rival))
      current < bound := by
  induction values generalizing current with
  | nil => simpa using current_lt
  | cons next rest ih =>
      simp only [List.foldl_cons]
      apply ih (max current (score next))
      · exact max_lt current_lt (all_lt next (List.mem_cons_self))
      · intro rival member
        exact all_lt rival (List.mem_cons_of_mem _ member)

theorem rival_le_runner_up
    (counts referenceCount : Histogram) (selected rival : Byte)
    (different : rival ≠ selected) :
    RC4ReferenceHostSelector.score counts referenceCount rival ≤
      runnerUpScore counts referenceCount selected := by
  have member : rival ∈ rivalList selected := by
    simp [rivalList, different]
  exact fold_member_le
    (RC4ReferenceHostSelector.score counts referenceCount)
    (rivalList selected)
    (RC4ReferenceHostSelector.score counts referenceCount
      (firstRival selected)) rival member

theorem certificate_iff_runner_up
    (counts referenceCount : Histogram) (n : Nat)
    (selected : Byte) :
    RC4ReferenceHostDecision.certificate counts referenceCount n selected ↔
      runnerUpScore counts referenceCount selected +
        2 * (n : Int) * 8193 <
        RC4ReferenceHostSelector.score counts referenceCount selected := by
  let score := RC4ReferenceHostSelector.score counts referenceCount
  let threshold : Int := 2 * (n : Int) * 8193
  constructor
  · intro certificate
    have hfirst : score (firstRival selected) <
        score selected - threshold := by
      have h := certificate (firstRival selected)
        (first_rival_ne selected)
      dsimp [RC4ReferenceHostDecision.certificate,
        RC4ReferenceHostSelector.score, score, threshold] at h ⊢
      omega
    have hall : ∀ rival ∈ rivalList selected,
        score rival < score selected - threshold := by
      intro rival member
      have different : rival ≠ selected := by
        simpa [rivalList] using member
      have h := certificate rival different
      dsimp [RC4ReferenceHostDecision.certificate,
        RC4ReferenceHostSelector.score, score, threshold] at h ⊢
      omega
    have h := fold_lt_bound score (rivalList selected)
      (score (firstRival selected))
      (score selected - threshold) hfirst hall
    change runnerUpScore counts referenceCount selected <
      score selected - threshold at h
    dsimp [score, threshold] at h ⊢
    omega
  · intro margin rival different
    have bound := rival_le_runner_up counts referenceCount
      selected rival different
    dsimp [RC4ReferenceHostDecision.certificate,
      RC4ReferenceHostSelector.score] at *
    omega

def scoreGap (counts referenceCount : Histogram)
    (selected : Byte) : Int :=
  RC4ReferenceHostSelector.score counts referenceCount selected -
    runnerUpScore counts referenceCount selected

def marginCertificateBool (counts referenceCount : Histogram)
    (n : Nat) (selected : Byte) : Bool :=
  decide (2 * (n : Int) * 8193 <
    scoreGap counts referenceCount selected)

theorem margin_certificate_bool_iff
    (counts referenceCount : Histogram) (n : Nat)
    (selected : Byte) :
    marginCertificateBool counts referenceCount n selected = true ↔
      RC4ReferenceHostDecision.certificate
        counts referenceCount n selected := by
  rw [certificate_iff_runner_up]
  constructor
  · intro accepted
    have h : 2 * (n : Int) * 8193 <
        scoreGap counts referenceCount selected :=
      of_decide_eq_true accepted
    dsimp [scoreGap] at h
    omega
  · intro h
    apply decide_eq_true
    dsimp [scoreGap]
    omega

theorem margin_certificate_bool_false_iff
    (counts referenceCount : Histogram) (n : Nat)
    (selected : Byte) :
    marginCertificateBool counts referenceCount n selected = false ↔
      ¬ RC4ReferenceHostDecision.certificate
        counts referenceCount n selected := by
  constructor
  · intro rejected certificate
    have accepted := (margin_certificate_bool_iff
      counts referenceCount n selected).2 certificate
    rw [rejected] at accepted
    cases accepted
  · intro missing
    cases status : marginCertificateBool
        counts referenceCount n selected with
    | false => rfl
    | true =>
        have certificate := (margin_certificate_bool_iff
          counts referenceCount n selected).1 status
        exact False.elim (missing certificate)

theorem whole_cookie_failure_bool_iff
    (counts referenceCount : Fin 30 → Histogram) (n : Nat)
    (selected correct : Fin 30 → Byte) :
    (∃ position : Fin 30,
      selected position ≠ correct position ∨
        marginCertificateBool (counts position)
          (referenceCount position) n (selected position) = false) ↔
    (∃ position : Fin 30,
      selected position ≠ correct position ∨
        ¬ RC4ReferenceHostDecision.certificate
          (counts position) (referenceCount position) n
          (selected position)) := by
  simp only [margin_certificate_bool_false_iff]

def wholeCookieMarginCertificateBool
    (counts referenceCount : Fin 30 → Histogram)
    (n : Nat) (selected : Fin 30 → Byte) : Bool :=
  (List.finRange 30).all (fun position =>
    marginCertificateBool (counts position)
      (referenceCount position) n (selected position))

theorem whole_cookie_margin_bool_iff
    (counts referenceCount : Fin 30 → Histogram)
    (n : Nat) (selected : Fin 30 → Byte) :
    wholeCookieMarginCertificateBool counts referenceCount n selected = true ↔
      ∀ position : Fin 30,
        RC4ReferenceHostDecision.certificate
          (counts position) (referenceCount position) n
          (selected position) := by
  simp [wholeCookieMarginCertificateBool,
    margin_certificate_bool_iff]

theorem bool_failure_event_mass_eq_certificate_failure
    {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ)
    (counts referenceCount : Ω → Fin 30 → Histogram)
    (selected : Ω → Fin 30 → Byte)
    (correct : Fin 30 → Byte) (n : Nat) :
    RC4AffinityJoint.eventMass mass (fun outcome =>
      ∃ position : Fin 30,
        selected outcome position ≠ correct position ∨
          marginCertificateBool
            (counts outcome position)
            (referenceCount outcome position) n
            (selected outcome position) = false) =
    RC4AffinityJoint.eventMass mass (fun outcome =>
      ∃ position : Fin 30,
        selected outcome position ≠ correct position ∨
          ¬ RC4ReferenceHostDecision.certificate
            (counts outcome position)
            (referenceCount outcome position) n
            (selected outcome position)) := by
  unfold RC4AffinityJoint.eventMass
  apply Finset.sum_congr rfl
  intro outcome _
  have equivalent := whole_cookie_failure_bool_iff
    (counts outcome) (referenceCount outcome) n
    (selected outcome) correct
  by_cases h : ∃ position : Fin 30,
      selected outcome position ≠ correct position ∨
        marginCertificateBool
          (counts outcome position)
          (referenceCount outcome position) n
          (selected outcome position) = false
  · have h' := equivalent.mp h
    simp [h, h']
  · have h' : ¬∃ position : Fin 30,
        selected outcome position ≠ correct position ∨
          ¬ RC4ReferenceHostDecision.certificate
            (counts outcome position)
            (referenceCount outcome position) n
            (selected outcome position) := by
      exact fun failure => h (equivalent.mpr failure)
    simp [h, h']

end Cryptopals.RC4ReferenceHostMargin
