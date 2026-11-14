import CompressionPrefixEnd
import CompressionSuffixReplacement

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionLiteralAlignment

open LZSS CompressionPrefixBarrier CompressionPrefixEnd CompressionTerminalSuffix CompressionSuffixReplacement

theorem empty_lookup_no_match (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache)
    (empty : positionsBefore input index (triple input index) = []) : bestMatch input index cache = noMatch := by
  by_cases room : index + 3 ≤ input.length
  · simp only [bestMatch, room, ite_true, exactCache (triple input index), empty, scanStarts]
  · simp [bestMatch, room]

theorem literal_run_tail_count (input : List Byte) (boundary source fuel start : Nat) (cache : Cache)
    (admitted : Admitted input boundary source) (before : start ≤ boundary)
    (literals : ∀ index, start ≤ index → index < boundary → positionsBefore input index (triple input index) = [])
    (exactCache : CacheExact input start cache) (enough : input.length - start ≤ fuel) :
    (compressLoop input fuel start cache).length = boundary - start + 1 := by
  obtain ⟨barrier, room, small, sourceBefore, near, single, copied⟩ := admitted
  induction fuel generalizing start cache with
  | zero => omega
  | succ fuel ih =>
      by_cases earlier : start < boundary
      · have within : start < input.length := by omega
        have choice := empty_lookup_no_match input start cache exactCache (literals start (by omega) earlier)
        have tail := ih (start + 1) (cacheRange input cache start 1) (by omega)
          (fun index lower upper => literals index (by omega) upper)
          (cache_range_exact input start 1 cache exactCache) (by omega)
        simp only [compressLoop, within, ite_true, choice, noMatch, consumed,
          show ¬3 ≤ 0 from by decide, ite_false, List.length_cons]
        omega
      · have atBoundary : start = boundary := by omega
        subst start
        simpa only [Nat.sub_self, Nat.zero_add] using
          full_tail_token_count input source boundary (fuel + 1) cache (by omega) small exactCache
            single near copied enough

theorem header_and_literals_length (input header : List Byte) (headerEnd boundary source : Nat)
    (headerLength : header.length = headerEnd) (same : SameBefore input header headerEnd)
    (headerBarrier : Barrier input headerEnd) (suffix : Admitted input boundary source)
    (ordered : headerEnd ≤ boundary)
    (literals : ∀ index, headerEnd ≤ index → index < boundary →
      positionsBefore input index (triple input index) = []) :
    (compress input).length = (compress header).length + 2 * (boundary - headerEnd) + 2 := by
  have tail : ∀ fuel cache, CacheExact input headerEnd cache → input.length - headerEnd ≤ fuel →
      (compressLoop input fuel headerEnd cache).length = boundary - headerEnd + 1 := by
    intro fuel cache exactCache enough
    exact literal_run_tail_count input boundary source fuel headerEnd cache suffix ordered literals exactCache enough
  have factored := factor_original_count input header headerEnd (boundary - headerEnd + 1)
    headerBarrier headerLength same tail
  omega

def HeaderAdmitted (input : List Byte) (headerEnd boundary : Nat) : Prop :=
  Barrier input headerEnd ∧ headerEnd ≤ boundary ∧
    ∀ index, headerEnd ≤ index → index < boundary → positionsBefore input index (triple input index) = []

def checkHeaderAdmitted (input : List Byte) (headerEnd boundary : Nat) : Bool :=
  decide (2 ≤ headerEnd ∧ headerEnd + 2 ≤ input.length ∧ headerEnd ≤ boundary) &&
    ((List.range (headerEnd - 2)).all (fun start => decide
      (triple input start ≠ triple input (headerEnd - 2))) &&
    ((List.range (headerEnd - 1)).all (fun start => decide
      (triple input start ≠ triple input (headerEnd - 1))) &&
    (List.range (boundary - headerEnd)).all (fun offset => decide
      (positionsBefore input (headerEnd + offset) (triple input (headerEnd + offset)) = []))))

theorem checked_header_admitted (input : List Byte) (headerEnd boundary : Nat)
    (accepted : checkHeaderAdmitted input headerEnd boundary = true) : HeaderAdmitted input headerEnd boundary := by
  simp only [checkHeaderAdmitted, Bool.and_eq_true] at accepted
  obtain ⟨bounds, first, second, literals⟩ := accepted
  have shape : 2 ≤ headerEnd ∧ headerEnd + 2 ≤ input.length ∧ headerEnd ≤ boundary := of_decide_eq_true bounds
  refine ⟨⟨shape.1, shape.2.1, ?_, ?_⟩, shape.2.2, ?_⟩
  · intro start prior
    exact of_decide_eq_true (List.all_eq_true.mp first start (List.mem_range.mpr prior))
  · intro start prior
    exact of_decide_eq_true (List.all_eq_true.mp second start (List.mem_range.mpr prior))
  · intro index lower upper
    have offset : index - headerEnd < boundary - headerEnd := by omega
    have checked := List.all_eq_true.mp literals (index - headerEnd) (List.mem_range.mpr offset)
    have equal : headerEnd + (index - headerEnd) = index := by omega
    simpa only [equal] using (of_decide_eq_true checked)

end Cryptopals.CompressionLiteralAlignment
