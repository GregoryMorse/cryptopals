import RC4ReferenceAlignment

/-! The host histogram loop starts with 256 zero bins and increments the
    observed ciphertext bin once per sample. This proof is independent of
    the distribution of the observations. -/
namespace Cryptopals.RC4ReferenceHistogramLoop

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def bump (counts : Histogram) (observed : Byte) : Histogram :=
  fun value => if value = observed then counts value + 1 else counts value

def tally {n : Nat} (observed : Fin n → Byte) : Histogram :=
  (List.finRange n).foldl (fun counts index => bump counts (observed index))
    (fun _ => 0)

def tallyListFrom (counts : Histogram) (observed : List Byte) : Histogram :=
  observed.foldl bump counts

/-- Saving an exact histogram and resuming with later observations gives
    precisely the same counts as one uninterrupted collection loop. -/
theorem tally_resume (counts : Histogram) (before after : List Byte) :
    tallyListFrom (tallyListFrom counts before) after =
      tallyListFrom counts (before ++ after) := by
  simp [tallyListFrom, List.foldl_append]

private theorem fold_tally {n : Nat} (observed : Fin n → Byte)
    (indices : List (Fin n)) (counts : Histogram) (value : Byte) :
    (indices.foldl (fun current index => bump current (observed index)) counts) value =
      counts value + indices.countP (fun index => observed index = value) := by
  induction indices generalizing counts with
  | nil => simp
  | cons index rest ih =>
      simp only [List.foldl_cons]
      rw [ih]
      by_cases same : observed index = value
      · simp [same, bump, eq_comm]
        omega
      · have reverse : value ≠ observed index := Ne.symm same
        simp [same, reverse, bump]

theorem tally_eq_histogram {n : Nat} (observed : Fin n → Byte) :
    tally observed = RC4SampleHist.histogram observed := by
  funext value
  rw [tally, fold_tally]
  simp only [zero_add]
  rw [← List.Nodup.card_eq_countP
    (P := fun index => observed index = value) (List.nodup_finRange n)]
  simp [RC4SampleHist.histogram, List.toFinset_finRange]

theorem tally_bin_le_sample_count {n : Nat}
    (observed : Fin n → Byte) (value : Byte) :
    tally observed value ≤ n := by
  rw [tally_eq_histogram]
  unfold RC4SampleHist.histogram
  exact (Finset.card_filter_le _ _).trans (by simp)

def ciphertextObservations {n : Nat}
    (runs : Fin 16 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) (index : Fin n) : Byte :=
  RC4Core.encryptByte
    (runs (RC4SampleHist.runIndex position) index)
    (RC4SampleHist.streamIndex position) (cookie position)

theorem tally_ciphertext_eq_alignment {n : Nat}
    (runs : Fin 16 → Fin n → RC4Core.Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) :
    tally (ciphertextObservations runs cookie position) =
      RC4ReferenceAlignment.ciphertextCounts runs cookie position := by
  exact tally_eq_histogram _

/-- For a 30-byte cookie the host makes sixteen alignment runs. Its
    preflight quotient check is sufficient to keep the signed query counter
    below the signed maximum. -/
theorem sixteen_run_query_counter_safe (prior samples : Int)
    (guard : samples ≤ (2 ^ 63 - 1 - prior) / 16) :
    prior + 16 * samples ≤ 2 ^ 63 - 1 := by
  omega

end Cryptopals.RC4ReferenceHistogramLoop
